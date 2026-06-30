import NextAuth from 'next-auth';
import CredentialsProvider from 'next-auth/providers/credentials';
import { verifyCredentials } from 'src/lib/memory-store';

export default NextAuth({
  providers: [
    CredentialsProvider({
      id: 'credentials',
      name: 'credentials',
      credentials: {
        username: {
          label: 'Username',
          type: 'text',
          placeholder: 'admin',
        },
        password: { label: 'Password', type: 'password' },
      },
      authorize: async (credentials) => {
        const username = credentials?.username || '';
        const password = credentials?.password || '';
        const user = verifyCredentials(username, password);
        if (!user) {
          return null;
        }
        return {
          username: user.username,
          role: user.role,
          permissions: user.permissions,
          tag: user.tag,
        };
      },
    }),
  ],
  session: { strategy: 'jwt' },
  secret: process.env.SECRET || process.env.NEXTAUTH_SECRET || 'phoenix-dev-secret',
  callbacks: {
    async session({ session, token }) {
      session.user = token.user;
      return session;
    },
    async jwt({ token, user }) {
      if (user) {
        token.user = user;
      }
      return token;
    },
  },
});
