import { useEffect, useState } from "react"
import { explain } from "./model"

// Requests for an old selection can never populate the new selection's view.
export function useResource<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<T>,
  refresh: number,
  interval?: number,
): { data?: T; error?: string } {
  const [result, setResult] = useState<{ key: string; data?: T; error?: string }>({ key })
  useEffect(() => {
    const controller = new AbortController()
    let timer: number | undefined
    const fetchNext = async () => {
      try {
        const data = await load(controller.signal)
        if (!controller.signal.aborted) setResult({ key, data })
      } catch (error) {
        if (!controller.signal.aborted) {
          setResult((old) => ({ key, data: old.key === key ? old.data : undefined, error: explain(error) }))
        }
      } finally {
        if (interval && !controller.signal.aborted) timer = window.setTimeout(fetchNext, interval)
      }
    }
    void fetchNext()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [key, load, refresh, interval])
  return result.key === key ? result : {}
}
