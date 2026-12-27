/**
 * Says in words who a list names, for example "sam@example.com.au, anyone at sre.example.com.au or the group
 * Database Owners". The server checks and stores the list.
 */
export function describePrincipals(list: string): string {
  const names = list
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      if (entry.startsWith('group:')) return `the group ${entry.slice('group:'.length)}`;
      if (entry.startsWith('*@')) return `anyone at ${entry.slice(2)}`;
      return entry;
    });
  return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} or ${names[names.length - 1]}`;
}
