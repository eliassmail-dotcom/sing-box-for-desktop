import { ConnectError } from "@connectrpc/connect";
import { BrowserWindow, app, dialog, ipcMain } from "electron";
import { copyFile, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";

import { ServiceStatus_Type } from "../shared/gen/daemon/started_service_pb";
import { ProfileContent_Type } from "../shared/gen/experimental/boxdd/desktop_service_pb";
import { PROFILES_CALL, PROFILES_CHANGED } from "../shared/ipc";
import type {
  ProfileCreate,
  GeneratorRecipe,
  GeneratorPreview,
  GeneratorApply,
  ProfileMetadata,
  ProfileMetadataPatch,
  ProfileType,
  ProfilesResult,
  ProfilesState,
} from "../shared/ipc";
import { writeApplicationCacheFile } from "./appCache";
import { desktopService, managedService } from "./daemon";
import { Preference, settingsDatabase } from "./database";
import { serviceStartOptions } from "./settings";
import { userAgent } from "./userAgent";
import { applicationService } from "./worker";
import { daemonState } from "./state";
import { createOperationQueue, replaceAcceptedProfile, refreshProfilesBatched } from "./profileOperationQueue.mjs";
import { generateLocalProfile, type GeneratedProfile } from "./localGeneratorCompiler.mjs";
import { generatorRecord, generatorRecordMeta, readGeneratorRecipe, saveGeneratorRecord, removeGeneratorRecord, makeGeneratorPreview, getGeneratorTicket, consumeGeneratorTicket } from "./localGeneratorStore";

const MINIMUM_UPDATE_INTERVAL_MINUTES = 15;
const DEFAULT_UPDATE_INTERVAL_MINUTES = 60;
const REMOTE_REQUEST_TIMEOUT_MILLISECONDS = 30_000;
const MAXIMUM_REMOTE_PROFILE_BYTES = 16 * 1024 * 1024;
const MAXIMUM_REMOTE_ERROR_BYTES = 64 * 1024;
const MAXIMUM_TIMER_DELAY_MILLISECONDS = 2 ** 31 - 1;

interface ProfileRow {
  id: string;
  name: string;
  type: string;
  remote_url: string | null;
  auto_update: number;
  auto_update_interval_minutes: number;
  last_updated: number | null;
  item_order: number;
}

function profilesDirectory(): string {
  return join(app.getPath("userData"), "profiles");
}

function contentPath(id: string): string {
  return join(profilesDirectory(), `${id}.json`);
}

async function atomicWriteFile(path: string, content: string): Promise<void> {
  await mkdir(profilesDirectory(), { recursive: true });
  const temporaryPath = `${path}.${crypto.randomUUID()}.tmp`;
  try {
    await writeFile(temporaryPath, content);
    await rename(temporaryPath, path);
  } finally {
    await unlink(temporaryPath).catch(() => {});
  }
}

const profileOperations = new Map<string, Promise<void>>();
const runServiceOperation = createOperationQueue();

function runProfileOperation<Result>(
  id: string,
  operation: () => Promise<Result>,
): Promise<Result> {
  const previous = profileOperations.get(id) ?? Promise.resolve();
  const result = previous.catch(() => {}).then(operation);
  const settled = result.then(
    () => {},
    () => {},
  );
  profileOperations.set(id, settled);
  return result.finally(() => {
    if (profileOperations.get(id) === settled) {
      profileOperations.delete(id);
    }
  });
}

const selectedProfilePreference = new Preference<string | null>(
  "selected_profile_id",
  null,
  (value) => {
    if (typeof value !== "string" || value === "") {
      throw new Error("invalid selected profile preference");
    }
    return value;
  },
);

function profileFromRow(row: ProfileRow): ProfileMetadata {
  const profile: ProfileMetadata = {
    id: row.id,
    name: row.name,
    type: row.type as ProfileType,
    autoUpdate: row.auto_update !== 0,
    autoUpdateIntervalMinutes: row.auto_update_interval_minutes,
  };
  const generated = generatorRecordMeta(row.id);
  if (generated) {
    profile.generatorOwned = true;
    profile.generatorRefreshable = generated.refreshable !== 0;
  }
  if (row.remote_url !== null) {
    profile.remoteUrl = row.remote_url;
  }
  if (row.last_updated !== null) {
    profile.lastUpdated = row.last_updated;
  }
  return profile;
}

function listProfiles(): ProfileMetadata[] {
  const rows = settingsDatabase()
    .prepare("SELECT * FROM profiles ORDER BY item_order ASC")
    .all() as unknown as ProfileRow[];
  return rows.map(profileFromRow);
}

function selectedProfileId(): string | null {
  return selectedProfilePreference.get();
}

function writeSelectedProfileId(id: string | null): void {
  selectedProfilePreference.set(id);
}

function findProfile(id: string): ProfileMetadata {
  const row = settingsDatabase()
    .prepare("SELECT * FROM profiles WHERE id = ?")
    .get(id) as ProfileRow | undefined;
  if (row === undefined) {
    throw new Error(`profile not found: ${id}`);
  }
  return profileFromRow(row);
}

// Mirrors the Apple client's ProfileManager.uniqueName: appends " (n)" until
// the name is free, so imported or created profiles never collide.
function uniqueName(baseName: string): string {
  const existing = new Set(listProfiles().map((profile) => profile.name));
  if (!existing.has(baseName)) {
    return baseName;
  }
  let counter = 1;
  while (existing.has(`${baseName} (${counter})`)) {
    counter += 1;
  }
  return `${baseName} (${counter})`;
}

const changeListeners: (() => void)[] = [];

export function onProfilesChanged(listener: () => void) {
  changeListeners.push(listener);
}

export function profilesState(): ProfilesState {
  return { selectedId: selectedProfileId(), profiles: listProfiles() };
}

function notifyChanged() {
  for (const window of BrowserWindow.getAllWindows()) {
    if (!window.webContents.isDestroyed()) {
      window.webContents.send(PROFILES_CHANGED);
    }
  }
  for (const listener of changeListeners) {
    listener();
  }
}

async function checkConfig(content: string): Promise<void> {
  await applicationService.checkConfig({ content });
}

async function readLimitedResponse(
  response: Response,
  maximumBytes: number,
): Promise<string> {
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > maximumBytes) {
    throw new Error(`response exceeds ${maximumBytes} bytes`);
  }
  if (response.body === null) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let totalLength = 0;
  for (;;) {
    const result = await reader.read();
    if (result.done) {
      break;
    }
    totalLength += result.value.byteLength;
    if (totalLength > maximumBytes) {
      await reader.cancel();
      throw new Error(`response exceeds ${maximumBytes} bytes`);
    }
    chunks.push(Buffer.from(result.value));
  }
  return Buffer.concat(chunks, totalLength).toString("utf-8");
}

// Mirrors libbox's HTTPClient (experimental/libbox/http.go): SetURL turns
// URL userinfo into a basic Authorization header, and Execute accepts only
// HTTP 200, reporting other statuses as "HTTP <Status>: <body>".
async function fetchRemoteContent(remoteUrl: string): Promise<string> {
  const requestUrl = new URL(remoteUrl);
  const headers = new Headers({ "User-Agent": userAgent() });
  if (requestUrl.username !== "" || requestUrl.password !== "") {
    const credentials = `${decodeURIComponent(requestUrl.username)}:${decodeURIComponent(requestUrl.password)}`;
    headers.set(
      "Authorization",
      `Basic ${Buffer.from(credentials).toString("base64")}`,
    );
    requestUrl.username = "";
    requestUrl.password = "";
  }
  const response = await fetch(requestUrl, {
    headers,
    signal: AbortSignal.timeout(REMOTE_REQUEST_TIMEOUT_MILLISECONDS),
  });
  if (response.status !== 200) {
    const status =
      response.statusText === ""
        ? String(response.status)
        : `${response.status} ${response.statusText}`;
    let body: string;
    try {
      body = await readLimitedResponse(response, MAXIMUM_REMOTE_ERROR_BYTES);
    } catch (error) {
      throw new Error(
        `HTTP ${status}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    throw new Error(`HTTP ${status}: ${body}`);
  }
  return await readLimitedResponse(response, MAXIMUM_REMOTE_PROFILE_BYTES);
}

async function insertProfile(
  profile: ProfileMetadata,
  content: string,
  generated?: GeneratedProfile,
  select = true,
): Promise<ProfileMetadata> {
  await atomicWriteFile(contentPath(profile.id), content);
  const store = settingsDatabase();
  store.transaction(() => {
    const nextOrder = (
      store
        .prepare(
          "SELECT COALESCE(MAX(item_order) + 1, 0) AS next_order FROM profiles",
        )
        .get() as {
        next_order: number;
      }
    ).next_order;
    store
      .prepare(
        `INSERT INTO profiles (id, name, type, remote_url, auto_update,
          auto_update_interval_minutes, last_updated, item_order)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        profile.id,
        profile.name,
        profile.type,
        profile.remoteUrl ?? null,
        profile.autoUpdate ? 1 : 0,
        profile.autoUpdateIntervalMinutes,
        profile.lastUpdated ?? null,
        nextOrder,
      );
    if (generated) saveGeneratorRecord(profile.id, generated);
    if (select) writeSelectedProfileId(profile.id);
  })();
  notifyChanged();
  reconfigureAutoUpdate();
  return profile;
}

async function importProfileData(
  fileName: string,
  data: Uint8Array,
): Promise<void> {
  if (fileName.toLowerCase().endsWith(".bpf")) {
    const content = await applicationService.decodeProfile({ data });
    await checkConfig(content.config);
    const remote = content.type === ProfileContent_Type.REMOTE;
    // Shared profile files carry LastUpdated in either seconds or milliseconds.
    let lastUpdated: number | undefined;
    if (remote && content.lastUpdated > 0n) {
      lastUpdated =
        content.lastUpdated > 100_000_000_000n
          ? Number(content.lastUpdated)
          : Number(content.lastUpdated) * 1000;
    }
    await runServiceOperation(() => insertProfile(
      {
        id: crypto.randomUUID(),
        name: uniqueName(content.name || basename(fileName, ".bpf")),
        type: remote ? "remote" : "local",
        remoteUrl: remote ? content.remotePath : undefined,
        autoUpdate: remote ? content.autoUpdate : false,
        autoUpdateIntervalMinutes:
          remote && content.autoUpdateInterval > 0
            ? content.autoUpdateInterval
            : DEFAULT_UPDATE_INTERVAL_MINUTES,
        lastUpdated,
      },
      content.config,
    ));
    return;
  }
  throw new Error(`unsupported profile file: ${fileName}`);
}

async function encodeProfileData(id: string): Promise<Uint8Array> {
  const profile = findProfile(id);
  const remote = profile.type === "remote";
  const encoded = await applicationService.encodeProfile({
    type: remote ? ProfileContent_Type.REMOTE : ProfileContent_Type.LOCAL,
    name: profile.name,
    config: await readFile(contentPath(id), "utf-8"),
    remotePath: remote ? profile.remoteUrl : undefined,
    autoUpdate: remote ? profile.autoUpdate : false,
    autoUpdateInterval: remote ? profile.autoUpdateIntervalMinutes : 0,
    lastUpdated:
      remote && profile.lastUpdated !== undefined
        ? BigInt(profile.lastUpdated)
        : 0n,
  });
  return encoded.data;
}

async function startServiceWithContent(content: string): Promise<void> {
  if (desktopService === null) {
    throw new Error("daemon is not available");
  }
  await desktopService.startService({
    configContent: content,
    options: await serviceStartOptions(),
  });
}

async function reloadIfSelectedAndRunningNow(id: string): Promise<void> {
  if (selectedProfileId() !== id) {
    return;
  }
  if (daemonState.status !== ServiceStatus_Type.STARTED) {
    return;
  }
  await startServiceWithContent(await readFile(contentPath(id), "utf-8"));
}

function intervalOrDefault(profile: ProfileMetadata): number {
  if (profile.autoUpdateIntervalMinutes > 0) {
    return Math.max(
      profile.autoUpdateIntervalMinutes,
      MINIMUM_UPDATE_INTERVAL_MINUTES,
    );
  }
  return DEFAULT_UPDATE_INTERVAL_MINUTES;
}

function canUpdateProfile(profile: ProfileMetadata): boolean {
  return profile.type === "remote" || profile.generatorRefreshable === true;
}

// A generator refresh is fail-closed: source fetch, compiler and core validation
// must all succeed before replacing the config; on a failed live apply restore
// the previous file and restart the previous graph. Keep recipe/timestamp intact.
async function replaceGeneratedProfile(id: string, generated: GeneratedProfile, options: {name?: string;start?: boolean;autoUpdate?: boolean;interval?:number;migrate?:boolean} = {}): Promise<void> {
  const profile = findProfile(id);
  if (options.migrate ? profile.type !== "remote" : (!profile.generatorOwned || profile.type !== "local")) throw new Error("NOT_GENERATOR_PROFILE");
  const next = generated.result.json;
  if (!next) throw new Error("GENERATION_FAILED");
  try { await checkConfig(next); } catch { throw new Error("CORE_CONFIG_VALIDATION_FAILED"); }
  return runServiceOperation(async () => {
  const old = await readFile(contentPath(id), "utf-8");
  const previousId = selectedProfileId();
  const running = daemonState.status === ServiceStatus_Type.STARTED;
  const apply = options.start === true || (running && previousId === id);
  const previousActive = apply && running && previousId ? await readFile(contentPath(previousId), "utf-8") : null;
  let liveAttempted = false;
  let written = false;
  try {
    if (next !== old) { await atomicWriteFile(contentPath(id), next); written = true; }
    if (apply && (next !== old || options.start)) {
      liveAttempted = true;
      await startServiceWithContent(next);
    }
    const db = settingsDatabase();
    db.transaction(() => {
      saveGeneratorRecord(id, generated);
      db.prepare("UPDATE profiles SET name=?, type=\'local\', remote_url=NULL, auto_update=?, auto_update_interval_minutes=?, last_updated=? WHERE id=?")
        .run(options.name ?? profile.name, generated.recipe.sourceKind === "url" && (options.autoUpdate ?? profile.autoUpdate) ? 1 : 0,
          options.interval ?? profile.autoUpdateIntervalMinutes, Date.now(), id);
      if (options.start) writeSelectedProfileId(id);
    })();
  } catch {
    let rollbackFailed = false;
    if (written) { try { await atomicWriteFile(contentPath(id), old); } catch { rollbackFailed = true; } }
    if (liveAttempted) {
      try {
        if (previousActive !== null && selectedProfileId() === previousId) await startServiceWithContent(previousActive);
        else if (!running && selectedProfileId() === previousId && managedService !== null) await managedService.stopService({});
      } catch { rollbackFailed = true; }
    }
    throw new Error(rollbackFailed ? "GENERATOR_ROLLBACK_FAILED" : "GENERATOR_APPLY_FAILED_PREVIOUS_RESTORED");
  }
  notifyChanged();
  reconfigureAutoUpdate();
  });
}

// All ordinary profile changes use the same fail-closed persistence path.
function replaceOrdinaryProfile(id: string, next: string, commit: () => void, expected?: string): Promise<void> {
  return runServiceOperation(async () => {
    findProfile(id);
    const live = selectedProfileId() === id && daemonState.status === ServiceStatus_Type.STARTED;
    await replaceAcceptedProfile(next, {
      expected,
      live,
      read: async () => {
        try { return await readFile(contentPath(id), "utf-8"); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
          throw error;
        }
      },
      validate: checkConfig,
      write: content => atomicWriteFile(contentPath(id), content),
      remove: () => unlink(contentPath(id)),
      apply: startServiceWithContent,
      commit,
    });
  });
}

function updateRemoteProfile(id: string, remoteOnly = false): Promise<void> {
  return runProfileOperation(id, async () => {
    const profile = findProfile(id);
    if (profile.generatorOwned) {
      if (remoteOnly) throw new Error("PROFILE_REFRESH_KIND_CHANGED");
      const recipe = readGeneratorRecipe(id);
      if (!recipe || recipe.sourceKind !== "url") throw new Error("NO_REFRESHABLE_SOURCE");
      // Explicit update must fetch a fresh upstream snapshot, never treat a stale
      // cache as success or route to a cloud generator on error.
      const generated = await generateLocalProfile(recipe, {previousSnapshot:generatorRecord(id)?.snapshot});
      await replaceGeneratedProfile(id, generated);
      return;
    }
    if (profile.type !== "remote" || !profile.remoteUrl) {
      throw new Error("not a remote profile");
    }
    const remoteContent = await fetchRemoteContent(profile.remoteUrl);
    await replaceOrdinaryProfile(profile.id, remoteContent, () => {
      settingsDatabase().prepare("UPDATE profiles SET last_updated = ? WHERE id = ?").run(Date.now(), profile.id);
    });
    notifyChanged();
  });
}

export async function selectProfile(id: string): Promise<void> {
  return runServiceOperation(async () => {
  findProfile(id);
  if (selectedProfileId() === id) {
    return;
  }
  writeSelectedProfileId(id);
  notifyChanged();
  await reloadIfSelectedAndRunningNow(id);
  });
}

export async function startSelectedProfile(): Promise<void> {
  return runServiceOperation(async () => {
  const selectedId = selectedProfileId();
  if (selectedId === null) {
    throw new Error("no profile selected");
  }
  const content = await readFile(contentPath(selectedId), "utf-8");
  await startServiceWithContent(content);
  });
}

let updateTimer: NodeJS.Timeout | null = null;
const lastUpdateAttempts = new Map<string, number>();

function nextUpdateTime(profile: ProfileMetadata): number {
  return (
    Math.max(profile.lastUpdated ?? 0, lastUpdateAttempts.get(profile.id) ?? 0) +
    intervalOrDefault(profile) * 60 * 1000
  );
}

async function runDueProfileUpdates(): Promise<void> {
  const now = Date.now();
  const dueProfiles = listProfiles().filter((profile) => {
    if (!canUpdateProfile(profile) || !profile.autoUpdate) {
      return false;
    }
    return nextUpdateTime(profile) <= now;
  });
  const parallelIDs = new Set(dueProfiles.filter(p => p.type === "remote" && !p.generatorOwned).map(p => p.id));
  const results = await refreshProfilesBatched(dueProfiles.map(p => p.id), async (id, parallel) => {
    lastUpdateAttempts.set(id, now);
    await updateRemoteProfile(id, parallel);
  }, id => parallelIDs.has(id));
  for (const result of results) if (!result.ok) console.error("scheduled profile refresh failed");
}

function reconfigureAutoUpdate(): void {
  if (updateTimer !== null) {
    clearTimeout(updateTimer);
    updateTimer = null;
  }
  const enabled = listProfiles().filter(
    (profile) => canUpdateProfile(profile) && profile.autoUpdate,
  );
  if (enabled.length === 0) {
    return;
  }
  const delay = Math.min(...enabled.map(nextUpdateTime)) - Date.now();
  updateTimer = setTimeout(() => {
    void runDueProfileUpdates().finally(() => {
      reconfigureAutoUpdate();
    });
  }, Math.min(Math.max(delay, 0), MAXIMUM_TIMER_DELAY_MILLISECONDS));
}

const handlers: Record<
  string,
  (...callArguments: never[]) => Promise<unknown>
> = {
  async list(): Promise<ProfilesState> {
    return profilesState();
  },

  async create(init: ProfileCreate): Promise<ProfileMetadata> {
    const profile: ProfileMetadata = {
      id: crypto.randomUUID(),
      name: uniqueName(init.name),
      type: init.type,
      autoUpdate: init.autoUpdate ?? init.type === "remote",
      autoUpdateIntervalMinutes:
        init.autoUpdateIntervalMinutes ?? DEFAULT_UPDATE_INTERVAL_MINUTES,
    };
    let content: string;
    if (init.type === "remote") {
      if (!init.remoteUrl) {
        throw new Error("missing remote URL");
      }
      profile.remoteUrl = init.remoteUrl;
      content = await fetchRemoteContent(init.remoteUrl);
      await checkConfig(content);
      profile.lastUpdated = Date.now();
    } else {
      content = init.content ?? "{}";
      if (init.content !== undefined) {
        await checkConfig(content);
      }
    }
    return await runServiceOperation(() => insertProfile(profile, content));
  },

  async updateMetadata(id: string, patch: ProfileMetadataPatch): Promise<void> {
    await runProfileOperation(id, async () => {
      const profile = findProfile(id);
      let remoteContent: string | null = null;
      if (
        patch.remoteUrl !== undefined &&
        profile.type === "remote" &&
        patch.remoteUrl !== profile.remoteUrl
      ) {
        remoteContent = await fetchRemoteContent(patch.remoteUrl);
      }
      const store = settingsDatabase();
      const commit = store.transaction(() => {
        if (patch.name !== undefined) {
          store
            .prepare("UPDATE profiles SET name = ? WHERE id = ?")
            .run(patch.name, id);
        }
        if (patch.remoteUrl !== undefined && profile.type === "remote") {
          store
            .prepare(
              "UPDATE profiles SET remote_url = ?, last_updated = ? WHERE id = ?",
            )
            .run(
              patch.remoteUrl,
              remoteContent === null
                ? (profile.lastUpdated ?? null)
                : Date.now(),
              id,
            );
        }
        if (patch.autoUpdate !== undefined) {
          store
            .prepare("UPDATE profiles SET auto_update = ? WHERE id = ?")
            .run(patch.autoUpdate ? 1 : 0, id);
        }
        if (patch.autoUpdateIntervalMinutes !== undefined) {
          store
            .prepare(
              "UPDATE profiles SET auto_update_interval_minutes = ? WHERE id = ?",
            )
            .run(
              Math.max(
                patch.autoUpdateIntervalMinutes,
                MINIMUM_UPDATE_INTERVAL_MINUTES,
              ),
              id,
            );
        }
      });
      if (remoteContent !== null) {
        await replaceOrdinaryProfile(id, remoteContent, () => { commit(); });
      } else {
        commit();
      }
      notifyChanged();
      reconfigureAutoUpdate();
    });
  },

  async remove(id: string): Promise<void> {
    await runProfileOperation(id, () => runServiceOperation(async () => {
      findProfile(id);
      const store = settingsDatabase();
      store.transaction(() => {
        removeGeneratorRecord(id);
      store.prepare("DELETE FROM profiles WHERE id = ?").run(id);
        if (selectedProfileId() === id) {
          const firstRow = store
            .prepare("SELECT id FROM profiles ORDER BY item_order ASC LIMIT 1")
            .get() as { id: string } | undefined;
          writeSelectedProfileId(firstRow === undefined ? null : firstRow.id);
        }
      })();
      try {
        await unlink(contentPath(id));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          throw error;
        }
      }
      notifyChanged();
      reconfigureAutoUpdate();
    }));
  },

  async reorder(ids: string[]): Promise<void> {
    const store = settingsDatabase();
    store.transaction(() => {
      const currentIds = (
        store
          .prepare("SELECT id FROM profiles ORDER BY item_order ASC")
          .all() as { id: string }[]
      ).map((row) => row.id);
      const known = new Set(currentIds);
      const ordered = ids.filter((id) => known.has(id));
      const orderedSet = new Set(ordered);
      ordered.push(...currentIds.filter((id) => !orderedSet.has(id)));
      const updateOrderStatement = store.prepare(
        "UPDATE profiles SET item_order = ? WHERE id = ?",
      );
      for (const [index, id] of ordered.entries()) {
        updateOrderStatement.run(index, id);
      }
    })();
    notifyChanged();
  },

  async select(id: string): Promise<void> {
    await selectProfile(id);
  },

  async readContent(id: string): Promise<string> {
    findProfile(id);
    return await readFile(contentPath(id), "utf-8");
  },

  async writeContent(id: string, content: string, expected?: string): Promise<void> {
    await runProfileOperation(id, async () => {
      if (findProfile(id).generatorOwned) throw new Error("EDIT_GENERATED_PROFILE_VIA_GENERATOR");
      await replaceOrdinaryProfile(id, content, () => {}, expected);
      notifyChanged();
    });
  },

  async readGeneratorRecipe(id: string): Promise<GeneratorRecipe | null> {
    findProfile(id);
    return readGeneratorRecipe(id);
  },

  async previewGenerator(recipe: GeneratorRecipe, id?: string, fresh = false, draftId?: string, mode: "generate"|"inspect" = "generate", migrate = false): Promise<GeneratorPreview> {
    const profile = id ? findProfile(id) : undefined;
    if (migrate ? profile?.type !== "remote" : (profile && !profile.generatorOwned)) throw new Error("NOT_GENERATOR_PROFILE");
    return await makeGeneratorPreview(recipe, id, fresh, checkConfig, draftId, mode, migrate ? profile?.remoteUrl : undefined);
  },

  async exportGenerator(ticket: string): Promise<boolean> {
    const { generated } = getGeneratorTicket(ticket);
    const result = await dialog.showSaveDialog({
      defaultPath: "local-generator.json",
      filters: [{name:"sing-box configuration",extensions:["json"]}],
    });
    if (result.canceled || !result.filePath || !generated.result.json) return false;
    await writeFile(result.filePath, generated.result.json);
    return true;
  },

  async applyGenerator(request: GeneratorApply): Promise<ProfileMetadata> {
    const name = request.name?.trim();
    if (!name || name.length>200) throw new Error("INVALID_PROFILE_NAME");
    const id = request.id ?? crypto.randomUUID();
    return runProfileOperation(id, async () => {
      const {generated, migrationURL} = getGeneratorTicket(request.ticket,request.id,true);
      if (request.migrate === true ? (!request.id || migrationURL === undefined || findProfile(id).type !== "remote" || findProfile(id).remoteUrl !== migrationURL) : migrationURL !== undefined) throw new Error("GENERATOR_PROFILE_CHANGED");
      const next = generated.result.json;
      if (!next) throw new Error("GENERATION_FAILED");
      const interval = Math.max(MINIMUM_UPDATE_INTERVAL_MINUTES, Math.min(1440,Math.floor(request.autoUpdateIntervalMinutes ?? DEFAULT_UPDATE_INTERVAL_MINUTES)));
      if (!Number.isFinite(interval)) throw new Error("INVALID_UPDATE_INTERVAL");
      const autoUpdate = generated.recipe.sourceKind === "url" && request.autoUpdate === true;
      if (listProfiles().some(p=>p.name===name&&p.id!==request.id)) throw new Error("PROFILE_NAME_ALREADY_EXISTS");
      if (request.id) {
        await replaceGeneratedProfile(id,generated,{name,start:request.start,autoUpdate,interval,migrate:request.migrate});
      } else {
        try { await checkConfig(next); } catch { throw new Error("CORE_CONFIG_VALIDATION_FAILED"); }
        await runServiceOperation(async () => {
        const previousId=selectedProfileId();
        const wasRunning=daemonState.status===ServiceStatus_Type.STARTED;
        const previousActive=request.start&&wasRunning&&previousId?await readFile(contentPath(previousId),"utf-8"):null;
        let inserted=false,attempted=false;
        try {
          await insertProfile({id,name,type:"local",autoUpdate,autoUpdateIntervalMinutes:interval,lastUpdated:Date.now()},next,generated,false);
          inserted=true;
          if (request.start) {
            attempted=true;
            await startServiceWithContent(next);
            writeSelectedProfileId(id);
          }
        } catch {
          let rollbackFailed=false;
          if (inserted) {
            try {
              const db=settingsDatabase();
              db.transaction(()=>{removeGeneratorRecord(id);db.prepare("DELETE FROM profiles WHERE id=?").run(id);writeSelectedProfileId(previousId);})();
              await unlink(contentPath(id));
            } catch { rollbackFailed=true; }
          } else { await unlink(contentPath(id)).catch(()=>{}); }
          if (attempted) {
            try {
              if (previousActive!==null && selectedProfileId()===previousId) await startServiceWithContent(previousActive);
              else if (!wasRunning && managedService!==null) await managedService.stopService({});
            } catch { rollbackFailed=true; }
          }
          notifyChanged();reconfigureAutoUpdate();
          throw new Error(rollbackFailed?"GENERATOR_ROLLBACK_FAILED":"GENERATOR_APPLY_FAILED_PREVIOUS_RESTORED");
        }
        });
      }
      consumeGeneratorTicket(request.ticket);
      notifyChanged();
      reconfigureAutoUpdate();
      return findProfile(id);
    });
  },

  async updateRemote(id: string): Promise<void> {
    await updateRemoteProfile(id);
  },

  async updateAllRemote(): Promise<{id:string;ok:boolean}[]> {
    const targets = listProfiles().filter(canUpdateProfile);
    const parallelIDs = new Set(targets.filter(p => p.type === "remote" && !p.generatorOwned).map(p => p.id));
    return await refreshProfilesBatched(targets.map(p => p.id), updateRemoteProfile, id => parallelIDs.has(id));
  },

  async startService(): Promise<void> {
    await startSelectedProfile();
  },

  async stopService(): Promise<void> {
    await runServiceOperation(async () => {
      if (managedService === null) throw new Error("daemon is not available");
      await managedService.stopService({});
    });
  },

  async takeOverService(): Promise<void> {
    await runServiceOperation(async () => {
      if (desktopService === null) throw new Error("daemon is not available");
      await desktopService.takeOverService({});
      daemonState.retryConnection();
    });
  },

  async pickImportFile(): Promise<{
    fileName: string;
    data: Uint8Array;
  } | null> {
    const result = await dialog.showOpenDialog({
      filters: [{ name: "sing-box profile", extensions: ["json", "bpf"] }],
      properties: ["openFile"],
    });
    if (result.canceled || result.filePaths.length === 0) {
      return null;
    }
    const filePath = result.filePaths[0];
    return { fileName: basename(filePath), data: await readFile(filePath) };
  },

  async importData(fileName: string, data: Uint8Array): Promise<void> {
    await importProfileData(fileName, data);
  },

  async decodeData(data: Uint8Array): Promise<{ name: string }> {
    const content = await applicationService.decodeProfile({ data });
    return { name: content.name };
  },

  async exportFile(id: string): Promise<boolean> {
    const profile = findProfile(id);
    const result = await dialog.showSaveDialog({
      defaultPath: `${profile.name}.json`,
      filters: [{ name: "sing-box configuration", extensions: ["json"] }],
    });
    if (result.canceled || !result.filePath) {
      return false;
    }
    await copyFile(contentPath(id), result.filePath);
    return true;
  },

  async exportData(id: string): Promise<boolean> {
    const profile = findProfile(id);
    const result = await dialog.showSaveDialog({
      defaultPath: `${profile.name}.bpf`,
      filters: [{ name: "sing-box profile", extensions: ["bpf"] }],
    });
    if (result.canceled || !result.filePath) {
      return false;
    }
    const data = await encodeProfileData(id);
    const cachePath = await writeApplicationCacheFile("share", ".bpf", data);
    await copyFile(cachePath, result.filePath);
    return true;
  },

  async encodeData(id: string): Promise<Uint8Array> {
    return await encodeProfileData(id);
  },
};

export function registerProfiles() {
  ipcMain.handle(
    PROFILES_CALL,
    async (
      _event,
      method: string,
      ...callArguments: unknown[]
    ): Promise<ProfilesResult> => {
      const handler = handlers[method];
      if (!handler) {
        return { ok: false, error: `unknown profiles method: ${method}` };
      }
      try {
        const value = await handler(...(callArguments as never[]));
        return { ok: true, value };
      } catch (error) {
        if (error instanceof ConnectError) {
          return { ok: false, error: error.rawMessage };
        }
        return {
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    },
  );
  reconfigureAutoUpdate();
}
