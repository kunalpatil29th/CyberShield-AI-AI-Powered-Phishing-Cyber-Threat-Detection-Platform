/**
 * Format an ISO-8601 timestamp string into a readable local date/time string.
 */
export function formatTimestamp(isoString) {
  if (!isoString) return 'N/A'
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return isoString
  return date.toLocaleString()
}
