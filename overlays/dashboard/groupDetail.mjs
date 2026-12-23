// Lean LX60 group snapshots carry at most ten members. Accept a full detail
// only if it matches the current group identity, count and all preview tags.
export function groupNeedsDetail(group) {
  return group.itemsTotal > group.items.length;
}
export function mergeGroupDetail(preview, detail) {
  if (!detail || detail.tag !== preview.tag || detail.type !== preview.type ||
      detail.itemsTotal !== preview.itemsTotal || groupNeedsDetail(detail)) return preview;
  const tags = new Set(detail.items.map(item => item.tag));
  if (tags.size !== detail.items.length ||
      !preview.items.every(item => tags.has(item.tag))) return preview;
  return { ...detail, selected: preview.selected, selectedUdp: preview.selectedUdp,
    isExpand: preview.isExpand, selectable: preview.selectable };
}
