const VNC_API_URL = process.env.WS_URL || 'http://127.0.0.1:9000';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.status(405).send({ message: 'Method Not Allowed' });
    return;
  }

  try {
    await fetch(`${VNC_API_URL}/restart`, { method: 'POST' });
    res.status(200).json('ok');
  } catch (error) {
    res.status(500).json({ error: 'Restart failed' });
  }
}
