/** What people read on every page when the disk of the server is nearly full. */
export function diskNotice(disk: { free_bytes: number; full: boolean }, admin: boolean): string {
  if (disk.full) {
    return `The disk of the Sliprail server is full, so nobody can sign in, request access, or connect. ${admin ? 'Free some space now.' : 'Ask an administrator to free some space.'}`;
  }
  const mb = disk.free_bytes / 2 ** 20;
  const left = mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.max(1, Math.floor(mb))} MB`;
  return `The disk of the Sliprail server has only ${left} left. When it is full, open sessions end, and nobody can sign in or connect.`;
}
