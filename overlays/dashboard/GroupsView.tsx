import { useEffect, useState } from "react";

import { proxyDisplayType, urlTestDelayTone } from "../api/format";
import { useStream } from "../api/stream";
import { useApi } from "../app/context";
import { showError } from "../app/errorStore";
import { usePendingValue } from "../app/hooks";
import { useI18n } from "../app/i18n";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { StreamStates } from "../components/StreamBanner";
import { Badge, Card, IconButton, MenuItem, Spinner, useContextMenu } from "../components/ui";
import type { Group, GroupItem } from "../gen/daemon/started_service_pb";
import styles from "./GroupsView.module.css";
import { cx } from "../lib/cx";
import { groupNeedsDetail, mergeGroupDetail } from "../lib/groupDetail.mjs";

export function GroupsView() {
  const api = useApi();
  const { t } = useI18n();
  const groups = useStream(api.groups);
  const [alphabetical, setAlphabetical] = useState(false);
  const displayedGroups = alphabetical ? [...groups.data.groups].sort((a,b) => a.tag.localeCompare(b.tag, undefined, {numeric:true})) : groups.data.groups;

  return (
    <div className="page">
      <PageHeader title={t("Groups")} />
      <StreamStates
        snapshot={groups}
        loaded={groups.data.loaded}
        empty={groups.data.groups.length === 0}
        emptyIcon="folder"
        emptyMessage={t("Empty groups")}
      />
      {groups.data.groups.length > 1 && <div className="row-actions">
        <button type="button" aria-pressed={alphabetical} onClick={()=>setAlphabetical(v=>!v)}>{alphabetical ? "По алфавиту" : "Порядок конфигурации"}</button>
      </div>}
      {displayedGroups.map((group) => (
        <GroupCard key={group.tag} group={group} />
      ))}
    </div>
  );
}

function GroupCard(props: { group: Group }) {
  const api = useApi();
  const { t } = useI18n();
  const preview = props.group;
  const [expanded, setExpandOverride] = usePendingValue(preview.isExpand);
  const [detail, setDetail] = useState<{ api: typeof api; group: Group } | null>(null);
  const [detailError, setDetailError] = useState(false);
  const wantsDetail = expanded && (groupNeedsDetail(preview) || preview.type === "urltest");
  useEffect(() => {
    if (!wantsDetail) {
      setDetail(null);
      setDetailError(false);
      return;
    }
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = async () => {
      try {
        const next = await api.client.getGroup({ tag: preview.tag }, { signal: controller.signal });
        if (!controller.signal.aborted) {
          setDetail({ api, group: next });
          setDetailError(false);
        }
      } catch {
        if (!controller.signal.aborted) setDetailError(true);
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(() => void refresh(), 4000);
      }
    };
    void refresh();
    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [api, preview.tag, preview.itemsTotal, wantsDetail]);
  const group = mergeGroupDetail(preview, detail?.api === api ? detail.group : undefined);
  const incomplete = groupNeedsDetail(group);
  const [testing, setTesting] = useState(false);
  const [visibleCount, setVisibleCount] = useState(100);
  const [nodeFilter, setNodeFilter] = useState('');
  const [order, setOrder] = useState<'source'|'name'|'delay'>('source');
  const query = nodeFilter.trim().toLocaleLowerCase();
  const matchingItems = query ? group.items.filter(item => item.tag.toLocaleLowerCase().includes(query)) : group.items;
  const items = order === 'source' ? matchingItems : [...matchingItems].sort((a,b) => order === 'name' ? a.tag.localeCompare(b.tag, undefined, {numeric:true}) : (a.urlTestDelay || Infinity) - (b.urlTestDelay || Infinity) || a.tag.localeCompare(b.tag));
  const [selected, setPendingSelection] = usePendingValue(group.selected);

  const toggleExpand = () => {
    const next = !expanded;
    setExpandOverride(next);
    if (!next) setVisibleCount(100);
    api.setGroupExpand(group.tag, next).catch(() => setExpandOverride(null));
  };

  const runURLTest = () => {
    setTesting(true);
    api
      .urlTest(group.tag)
      .catch(showError)
      .finally(() => setTesting(false));
  };

  const selectItem = (item: GroupItem) => {
    if (!group.selectable || item.tag === selected) {
      return;
    }
    setPendingSelection(item.tag);
    api.selectOutbound(group.tag, item.tag).catch((error: unknown) => {
      setPendingSelection(null);
      showError(error);
    });
  };

  return (
    <div className={cx(styles.groupCard, expanded && styles.expanded)}>
      <Card
        title={
          <>
            {group.tag}
            <span style={{ marginLeft: 8, color: "var(--text-faint)", fontWeight: 500 }}>
              {proxyDisplayType(group.type)}
            </span>
          </>
        }
        actions={
          <>
            <Badge>{Math.max(group.items.length, group.itemsTotal)}</Badge>
            <IconButton title={t("URL test")} onClick={runURLTest} disabled={testing || group.checkRunning}>
              {(testing || group.checkRunning) ? <Spinner /> : <Icon name="speed" />}
            </IconButton>
            <IconButton
              title={expanded ? t("Collapse") : t("Expand")}
              onClick={toggleExpand}
            >
              <Icon name={expanded ? "expand_less" : "expand_more"} />
            </IconButton>
          </>
        }
      >
        {expanded && group.type === "urltest" && (
          <div style={{ color: "var(--text-faint)", fontSize: 12, marginBottom: 8 }}>
            {group.checkUrgent ? "Срочная проверка" : group.checkRunning ? "Проверка узлов" : group.lastCheckTime > 0n ? "Проверено: " + new Date(Number(group.lastCheckTime) * 1000).toLocaleTimeString() : ""}
            {group.intervalSeconds > 0n && " · Интервал: " + group.intervalSeconds.toString() + " с"}
            {group.lastSwitchReason && " · " + (({ "urgent-probe": "Срочное переключение", "health-check": "По результатам проверки", "dial-failover": "Резервное соединение", "manual-cycle": "Ручное переключение", "selection": "Смена узла"} as Record<string, string>)[group.lastSwitchReason] ?? group.lastSwitchReason)}
          </div>
        )}
        {expanded && (group.items.length > 1 || incomplete) && <div className="row-actions" style={{marginBottom:8}}>
          <input type="search" aria-label="Фильтр узлов" placeholder="Фильтр узлов" value={nodeFilter} onChange={e=>{setNodeFilter(e.target.value);setVisibleCount(100);}} />
          <select aria-label="Сортировка узлов" value={order} onChange={e=>{setOrder(e.target.value as typeof order);setVisibleCount(100);}}>
            <option value="source">Порядок конфигурации</option>
            <option value="name">По имени</option>
            <option value="delay">По задержке</option>
          </select>
        </div>}
        {expanded && incomplete && <div role="status">Загружено {group.items.length} из {group.itemsTotal} узлов{detailError ? "; не удалось получить полный список" : "; загружается полный список"}</div>}
        {expanded ? (
          <div className={styles.groupItems}>
            {items.slice(0, visibleCount).map((item) => (
              <GroupItemCard
                key={item.tag}
                item={item}
                selected={item.tag === selected}
                onSelect={() => selectItem(item)}
              />
            ))}
            {items.length === 0 && query && <span>{incomplete ? "Нет совпадений среди загруженных узлов" : "Нет совпадений"}</span>}
            {visibleCount < items.length && (
              <button type="button" onClick={() => setVisibleCount(n => n + 100)}>Показать ещё ({items.length - visibleCount})</button>
            )}
          </div>
        ) : (
          <div className={styles.groupDots}>
            {group.items.map((item) => {
              const tone = item.urlTestDelay > 0 ? urlTestDelayTone(item.urlTestDelay) : "";
              return (
                <span
                  key={item.tag}
                  className={cx(styles.groupDot, styles[tone], item.tag === selected && styles.selected)}
                  title={`${item.tag}${item.urlTestDelay > 0 ? ` (${item.urlTestDelay}ms)` : ""}`}
                />
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}

function GroupItemCard(props: { item: GroupItem; selected: boolean; onSelect: () => void }) {
  const api = useApi();
  const { t } = useI18n();
  const item = props.item;
  const menu = useContextMenu(
    <MenuItem icon="speed" onSelect={() => api.urlTest(item.tag).catch(showError)}>
      {t("URL test")}
    </MenuItem>,
  );

  return (
    <>
      <button
        type="button"
        className={cx(styles.groupItem, props.selected && styles.selected)}
        onClick={props.onSelect}
        {...menu.triggerProps}
      >
        <span className={styles.itemTag}>{item.tag}</span>
        <span className={styles.itemMeta}>
          <span>{proxyDisplayType(item.type)}</span>
          {item.penalties > 0 && <span title="Штрафы">⚠ {item.penalties}</span>}
          {item.urlTestDelay > 0 && (
            <span className={cx(styles.delayText, styles[urlTestDelayTone(item.urlTestDelay)])}>
              {item.urlTestDelay}ms
            </span>
          )}
        </span>
      </button>
      {menu.element}
    </>
  );
}
