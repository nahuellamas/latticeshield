/**
 * react.ts — the four hooks usePQCSession uses, enough to call it once as one mounted
 * component. React is an optional peer dependency and is not installed here. Test files
 * declare the mock themselves:
 *   vi.mock('react', async () => (await import('./support/react.js')).react);
 */

/** Every value given to a state setter, in order. */
export const updates: unknown[] = [];
let cleanups: (() => void)[] = [];

export const statuses = (): unknown[] => updates.filter((value) => typeof value === 'string');

export function resetReact(): void {
  updates.length = 0;
  cleanups = [];
}

export function unmount(): void {
  for (const cleanup of cleanups) cleanup();
}

export const react = {
  useState: (initial: unknown) => [initial, (value: unknown) => updates.push(value)],
  useRef: (current: unknown) => ({ current }),
  useCallback: (fn: unknown) => fn,
  useEffect: (fn: () => () => void) => {
    cleanups.push(fn());
  },
};
