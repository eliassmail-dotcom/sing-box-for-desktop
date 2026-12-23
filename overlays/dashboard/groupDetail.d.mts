import type { Group } from "../gen/daemon/started_service_pb";
export function groupNeedsDetail(group: Group): boolean;
export function mergeGroupDetail(preview: Group, detail?: Group): Group;
