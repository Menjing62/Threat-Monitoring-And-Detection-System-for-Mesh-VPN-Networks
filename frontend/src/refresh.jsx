// Auto-refresh (FR26). Every page loads its data through usePolling(), which
// reloads every POLL_SECONDS unless refreshing is paused. "Refresh now"
// reloads every page section at once.
import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'

export const POLL_SECONDS = 5

const RefreshContext = createContext(null)

export function RefreshProvider({ children }) {
  const [paused, setPaused] = useState(false)
  const [refreshKey, setRefreshKey] = useState(0)
  const [lastUpdated, setLastUpdated] = useState(null)
  const refreshNow = useCallback(() => setRefreshKey((k) => k + 1), [])
  const markUpdated = useCallback(() => setLastUpdated(new Date()), [])
  return (
    <RefreshContext.Provider value={{ paused, setPaused, refreshKey, refreshNow, lastUpdated, markUpdated }}>
      {children}
    </RefreshContext.Provider>
  )
}

export function useRefresh() {
  return useContext(RefreshContext)
}

// Loads data now, then again every POLL_SECONDS. Returns { data, error }.
// `deps` works like useEffect's list: change a filter and it reloads at once.
export function usePolling(loader, deps = []) {
  const { paused, refreshKey, markUpdated } = useRefresh()
  const [state, setState] = useState({ data: null, error: null })
  const loaderRef = useRef(loader)
  loaderRef.current = loader

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const data = await loaderRef.current()
        if (!cancelled) {
          setState({ data, error: null })
          markUpdated()
        }
      } catch (error) {
        if (!cancelled) setState((old) => ({ data: old.data, error: error.message }))
      }
    }
    load()
    if (paused) return () => { cancelled = true }
    const timer = setInterval(load, POLL_SECONDS * 1000)
    return () => { cancelled = true; clearInterval(timer) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paused, refreshKey, markUpdated, ...deps])

  return state
}
