// Intermediate-level Blog API — with realistic intermediate mistakes:
// auth middleware that decodes but never verifies the JWT signature, no
// registration validation, and a slow endpoint.
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json());

const SECRET = 'dev-secret-change-me';

const users = [
  { id: 1, username: 'admin', passwordHash: bcrypt.hashSync('password123', 8), email: 'admin@example.com' }
];
let nextUserId = 2;

const posts = [{ id: 1, authorId: 1, title: 'Hello World', body: 'My first post!' }];
let nextPostId = 2;

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Bug: no validation at all — empty/malformed input is accepted.
app.post('/api/auth/register', (req, res) => {
  const { username, password, email } = req.body || {};
  const user = { id: nextUserId++, username, email, passwordHash: bcrypt.hashSync(password || '', 8) };
  users.push(user);
  res.status(201).json({ id: user.id, username: user.username, email: user.email });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(401).json({ error: 'Invalid credentials' });
  const user = users.find(u => u.username === username);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign({ sub: user.id, username: user.username }, SECRET);
  res.json({ token });
});

// Bug: jwt.decode() only parses the payload, it never checks the
// signature — any well-formed-looking token (even a forged one) passes.
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token provided' });
  const decoded = jwt.decode(token);
  if (!decoded) return res.status(403).json({ error: 'Invalid token' });
  req.user = decoded;
  next();
}

// Bug: synchronous busy-loop makes every request to this route slow.
app.get('/api/posts', (req, res) => {
  const start = Date.now();
  while (Date.now() - start < 600) { /* pretend to do work */ }
  res.json(posts);
});

app.post('/api/posts', requireAuth, (req, res) => {
  const { title, body } = req.body || {};
  const post = { id: nextPostId++, authorId: req.user.sub, title, body };
  posts.push(post);
  res.status(201).json(post);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));

module.exports = app;
