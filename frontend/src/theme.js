// Dark / light theme (Stage 9). The choice is kept in the browser; dark is the
// default. index.html applies the saved theme before the page draws, so the
// page never flashes the wrong colours.
import { useEffect, useState } from 'react'

const KEY = 'mesh-monitor-theme'

function savedTheme() {
  try {
    return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'   // storage blocked: fall back to the default
  }
}

export function useTheme() {
  const [theme, setTheme] = useState(savedTheme)
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem(KEY, theme) } catch { /* not saved; still applied */ }
  }, [theme])
  const toggle = () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))
  return [theme, toggle]
}
