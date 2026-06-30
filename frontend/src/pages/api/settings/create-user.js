import { createUser } from 'src/lib/memory-store';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const { username, password, role, tag } = req.body || {};

  if (!username || !password) {
    res.status(400).json({ error: 'Username and password are required' });
    return;
  }

  try {
    const user = createUser({
      username,
      password,
      role: role || 'user',
      tag: tag || 'ALL',
    });
    res.json({
      id: user.id,
      username: user.username,
      role: user.role,
      tag: user.tag,
      permissions: user.permissions,
    });
  } catch (error) {
    res.status(400).json({ error: 'An error occured while trying to create the user' });
  }
}
