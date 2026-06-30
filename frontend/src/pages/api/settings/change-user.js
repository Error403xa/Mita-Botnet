import { updateUserPermissions } from 'src/lib/memory-store';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const { username, permissions } = req.body || {};
  try {
    updateUserPermissions(username, permissions);
    res.status(200).json({ message: 'ok' });
  } catch (error) {
    res.status(500).json({ error: 'Error' });
  }
}
