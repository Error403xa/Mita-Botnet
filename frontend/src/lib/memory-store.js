import crypto from 'crypto';

function hashPassword(password) {
  return crypto.createHash('sha256').update(String(password)).digest('hex');
}

const globalStore = globalThis;

if (!globalStore.__phoenixMemoryStore) {
  const defaultAdminUsername = process.env.DEFAULT_ADMIN_USERNAME || 'admin';
  const defaultAdminPassword = process.env.DEFAULT_ADMIN_PASSWORD || 'admin123';

  globalStore.__phoenixMemoryStore = {
    seq: 1,
    users: [
      {
        id: 1,
        username: defaultAdminUsername,
        password: hashPassword(defaultAdminPassword),
        role: 'admin',
        tag: 'ALL',
        permissions: '1111111',
      },
      {
        id: 2,
        username: 'test',
        password: hashPassword('test123'),
        role: 'admin',
        tag: 'ALL',
        permissions: '1111111',
      },
    ],
  };
}

export const memoryStore = globalStore.__phoenixMemoryStore;

export { hashPassword };

export function getUsers() {
  return [...memoryStore.users];
}

export function findUserByUsername(username) {
  return memoryStore.users.find((user) => user.username === username) || null;
}

export function createUser({ username, password, role, tag }) {
  if (findUserByUsername(username)) {
    throw new Error('User already exists');
  }

  memoryStore.seq += 1;
  const user = {
    id: memoryStore.seq,
    username: String(username),
    password: hashPassword(password),
    role: role || 'user',
    tag: tag || 'ALL',
    permissions: role === 'admin' ? '1111111' : '0000000',
  };
  memoryStore.users.push(user);
  return user;
}

export function updateUserRole(username, role) {
  const user = findUserByUsername(username);
  if (!user) {
    throw new Error('User not found');
  }
  user.role = role;
  if (role === 'admin' && user.permissions === '0000000') {
    user.permissions = '1111111';
  }
  return user;
}

export function updateUserPermissions(username, permissions) {
  const user = findUserByUsername(username);
  if (!user) {
    throw new Error('User not found');
  }
  user.permissions = String(permissions);
  return user;
}

export function deleteUsers(usernames) {
  const nameSet = new Set((usernames || []).map((item) => String(item)));
  memoryStore.users = memoryStore.users.filter(
    (user) => (user.username === 'admin') || !nameSet.has(user.username),
  );
}

export function verifyCredentials(username, password) {
  const user = findUserByUsername(username);
  if (!user) {
    return null;
  }
  const hashed = hashPassword(password);
  if (hashed !== user.password) {
    return null;
  }
  return user;
}

export function changePassword(username, oldPass, newPass) {
  const user = verifyCredentials(username, oldPass);
  if (!user) {
    return false;
  }
  user.password = hashPassword(newPass);
  return true;
}
