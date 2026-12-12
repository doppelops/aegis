import { start, stop } from './harness';

// Playwright runs globalSetup in the main process, so the origin server started here lives until teardown.
export default async function globalSetup(): Promise<() => Promise<void>> {
  await start();
  return async () => {
    stop();
  };
}
