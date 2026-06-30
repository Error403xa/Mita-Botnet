const VNC_API_URL = process.env.WS_URL || 'http://127.0.0.1:9000';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  const { idbot, idgesture } = req.body || {};

  try {
    const response = await fetch(`${VNC_API_URL}/gestures/delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idbot, idgesture }),
    });
    const data = await response.json();
    res.status(200).json({ results: data });
  } catch (error) {
    res.status(200).json({ error: 'Failed to delete gesture' });
  }
}
