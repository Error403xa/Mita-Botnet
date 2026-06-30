import { verifyCredentials } from 'src/lib/memory-store';

export default async function handle(req, res) {
  if (req.method !== 'POST') {
    res.status(405).end(`The HTTP ${req.method} method is not supported at this route.`);
    return;
  }

  const username = req.body?.username || '';
  const password = req.body?.password || '';
  const user = verifyCredentials(username, password);

  if (!user) {
    res.status(400).end('Invalid credentials');
    return;
  }

  res.json({
    username: user.username,
    role: user.role,
    permissions: user.permissions,
    tag: user.tag,
  });
}
