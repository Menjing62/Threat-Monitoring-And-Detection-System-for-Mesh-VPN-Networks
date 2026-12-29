// Shows a loading message or an error banner while data is not ready.
export default function PageState({ error, loading }) {
  if (error) return <div className="banner error">Could not load data from the backend: {error}</div>
  if (loading) return <p className="muted">Loading...</p>
  return null
}
