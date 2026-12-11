// Serialize service-affecting profile changes, including manual stop/start.
export function createOperationQueue() {
  let tail = Promise.resolve();
  return operation => {
    const result = tail.then(operation);
    tail = result.then(() => {}, () => {});
    return result;
  };
}

// Caller holds both per-profile and service-operation locks. Validate first,
// commit metadata last, and restore the exact accepted bytes/runtime on failure.
export async function replaceAcceptedProfile(next, ops) {
  const previous = await ops.read();
  if (ops.expected !== undefined && previous !== ops.expected) {
    throw Error("PROFILE_REVISION_CHANGED");
  }
  await ops.validate(next);
  const changed = previous !== next;
  if (changed && ops.live && previous === null) {
    throw Error("PROFILE_PREVIOUS_CONFIG_MISSING");
  }
  let written = false, applyAttempted = false;
  try {
    if (changed) {
      await ops.write(next);
      written = true;
      if (ops.live) {
        applyAttempted = true;
        await ops.apply(next);
      }
    }
    await ops.commit();
  } catch {
    let rollbackFailed = false;
    if (written) {
      try {
        if (previous === null) await ops.remove();
        else await ops.write(previous);
      } catch { rollbackFailed = true; }
    }
    if (applyAttempted && previous !== null) {
      try { await ops.apply(previous); } catch { rollbackFailed = true; }
    }
    throw Error(rollbackFailed ? "PROFILE_ROLLBACK_FAILED" : "PROFILE_APPLY_FAILED_PREVIOUS_RESTORED");
  }
}

// Bounded, independent refreshes. Do not retry failed downloads automatically
// or report stale snapshots as fresh.
export async function refreshProfilesSequentially(ids, refresh) {
  const results = [];
  for (const id of new Set(ids)) {
    try { await refresh(id); results.push({id, ok:true}); }
    catch { results.push({id, ok:false}); }
  }
  return results;
}

// Remote profile fetches can overlap. Generated profiles remain exclusive,
// while all commits/live applies are still protected by the service queue.
export async function refreshProfilesBatched(ids, refresh, parallelEligible) {
  const pending = [...new Set(ids)];
  const results = [];
  const attempt = async (id, parallel) => {
    try { await refresh(id, parallel); return {id, ok:true}; }
    catch { return {id, ok:false}; }
  };
  for (let i = 0; i < pending.length;) {
    if (!parallelEligible(pending[i])) {
      results.push(await attempt(pending[i++], false));
      continue;
    }
    const batch = [];
    while (i < pending.length && batch.length < 3 && parallelEligible(pending[i])) {
      batch.push(pending[i++]);
    }
    results.push(...await Promise.all(batch.map(id => attempt(id, true))));
  }
  return results;
}
