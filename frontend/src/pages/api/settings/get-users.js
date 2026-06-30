import { getSession } from 'next-auth/react';
import { getUsers } from 'src/lib/memory-store';

export default async function handle(req, res) {
  const session = await getSession({ req });
  if (!session) {
    res.status(401).json({ error: 'Not authenticated' });
    return;
  }

  const users = getUsers().map(({ id, username, role, tag, permissions }) => ({
    id,
    username,
    role,
    tag,
    permissions,
  }));

  res.status(200).json({ users });
}
