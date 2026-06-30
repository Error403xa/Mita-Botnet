import { getSession } from 'next-auth/react';

const VNC_API_URL = process.env.WS_URL || 'http://127.0.0.1:9000';

export default async function handle(req, res) {
  const { idbot } = req.query;
  const session = await getSession({ req });
  if (!session) {
    res.status(401).json({ error: 'Not authenticated' });
    return;
  }

  try {
    const response = await fetch(`${VNC_API_URL}/gestures/${encodeURIComponent(idbot)}`);
    const data = await response.json();
    res.status(200).json({ results: data.results || [] });
  } catch (error) {
    res.status(200).json({ error: 'Failed to fetch gestures' });
  }
}
