// Serialize service-affecting profile changes, including manual stop/start.
export function createOperationQueue() {
  let tail = Promise.resolve();
  return operation => {
    const result = tail.then(operation);
    tail = result.then(() => {}, () => {});
    return result;
  };
}
