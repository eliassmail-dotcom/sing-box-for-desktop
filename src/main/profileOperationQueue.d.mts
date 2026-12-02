export function createOperationQueue(): <T>(operation: () => Promise<T>) => Promise<T>;
