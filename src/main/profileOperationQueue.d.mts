export function createOperationQueue(): <T>(operation: () => Promise<T>) => Promise<T>;
export function replaceAcceptedProfile(next: string, ops: {
  read: () => Promise<string | null>;
  expected?: string;
  validate: (content: string) => Promise<void>;
  write: (content: string) => Promise<void>;
  remove: () => Promise<void>;
  live: boolean;
  apply: (content: string) => Promise<void>;
  commit: () => void | Promise<void>;
}): Promise<void>;
export function refreshProfilesSequentially(ids: string[], refresh: (id: string) => Promise<void>): Promise<{id:string;ok:boolean}[]>;
