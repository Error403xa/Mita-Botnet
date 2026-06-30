import { changePassword } from 'src/lib/memory-store';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const { username, old_pass: oldPass, password: newPass } = req.body || {};
  if (!username || !oldPass || !newPass) {
    res.status(400).json({ error: 'Missing required fields' });
    return;
  }

  const changed = changePassword(username, oldPass, newPass);
  if (!changed) {
    res.status(200).json({ error: 'Wrong password' });
    return;
  }

  res.status(200).json({ message: 'ok' });
}
