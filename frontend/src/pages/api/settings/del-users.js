import { deleteUsers } from 'src/lib/memory-store';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const { usernames } = req.body || {};
  try {
    deleteUsers(Array.isArray(usernames) ? usernames : [usernames]);
    res.status(200).json({ message: 'Users deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'An error occurred while deleting the user' });
  }
}
