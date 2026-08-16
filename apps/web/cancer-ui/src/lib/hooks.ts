import { useCallback, useEffect, useState } from "react";

export function useRefresh() {
  const [version, setVersion] = useState(0);
  const refresh = useCallback(() => setVersion((v) => v + 1), []);
  return { version, refresh };
}

export function useApi<T>(fetcher: () => Promise<T>, deps: ReadonlyArray<unknown> = []) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    fetcher()
      .then((result) => {
        if (active) {
          setData(result);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unknown request failure");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, deps);

  return { data, loading, error };
}

export function useMutation<TInput, TOutput>(mutation: (input: TInput) => Promise<TOutput>) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const execute = useCallback(
    async (input: TInput) => {
      setLoading(true);
      setError(null);
      try {
        return await mutation(input);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : "Mutation failed";
        setError(message);
        throw err;
      } finally {
        setLoading(false);
      }
    },
    [mutation],
  );

  return { execute, loading, error };
}
