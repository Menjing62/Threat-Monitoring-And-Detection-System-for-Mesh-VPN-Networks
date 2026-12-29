// Line icons for the sidebar (Stage 9). Plain SVG, no icon library.
const base = {
  width: 18, height: 18, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
  strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true,
}

export const Icons = {
  // Four joined nodes: the mesh itself (also the brand mark).
  mesh: (props) => (
    <svg {...base} {...props}>
      <circle cx="5" cy="6" r="2.2" /><circle cx="19" cy="6" r="2.2" />
      <circle cx="5" cy="18" r="2.2" /><circle cx="19" cy="18" r="2.2" />
      <path d="M7.2 6h9.6M7.2 18h9.6M5 8.2v7.6M19 8.2v7.6M6.6 7.6l10.8 8.8M17.4 7.6 6.6 16.4" />
    </svg>
  ),
  dashboard: (props) => (
    <svg {...base} {...props}><path d="M4 13h6V4H4zM14 20h6v-9h-6zM14 4h6v4h-6zM4 20h6v-3H4z" /></svg>
  ),
  nodes: (props) => (
    <svg {...base} {...props}>
      <rect x="3" y="4" width="18" height="6" rx="1.5" /><rect x="3" y="14" width="18" height="6" rx="1.5" />
      <path d="M7 7h.01M7 17h.01" />
    </svg>
  ),
  network: (props) => (
    <svg {...base} {...props}><path d="M3 12h4l3-7 4 14 3-7h4" /></svg>
  ),
  alerts: (props) => (
    <svg {...base} {...props}>
      <path d="M12 3 2.5 20h19z" /><path d="M12 10v4M12 17h.01" />
    </svg>
  ),
  simulation: (props) => (
    <svg {...base} {...props}>
      <path d="M9 3h6M10 3v6l-5.5 9.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3" />
      <path d="M7.5 15h9" />
    </svg>
  ),
  history: (props) => (
    <svg {...base} {...props}>
      <path d="M3 12a9 9 0 1 0 3-6.7L3 8" /><path d="M3 3v5h5M12 7v5l3 2" />
    </svg>
  ),
  sun: (props) => (
    <svg {...base} {...props}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </svg>
  ),
  moon: (props) => (
    <svg {...base} {...props}><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" /></svg>
  ),
}
