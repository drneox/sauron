/** Host search shared by the host list and the remediation view. "*.acme.com" is the
 * subdomains of acme.com; a query that is exactly one of the known hosts is that host
 * alone (not every name that contains it); anything else matches by substring. */
export function hostSearch(query: string, known: Iterable<string>): (value: string, extra?: string[]) => boolean {
  const q = query.trim().toLowerCase()
  if (!q) return () => true
  if (q.startsWith('*.') && q.length > 2) {
    const suffix = q.slice(1)
    return (value) => value.toLowerCase().endsWith(suffix)
  }
  for (const k of known) {
    if (k.toLowerCase() === q) return (value) => value.toLowerCase() === q
  }
  return (value, extra = []) => value.toLowerCase().includes(q) || extra.some((x) => x.toLowerCase().includes(q))
}
