/**
 * 活动签名纪念册 - 后端服务
 *
 * 技术栈：Express + JWT + bcryptjs + JSON 文件持久化
 * 启动方式：node server.js
 * 默认端口：3000
 */

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ======================== 配置 ========================
const PORT = process.env.PORT || 3000;
// JWT 密钥：每次重启服务器自动生成新的（生产环境应使用固定环境变量）
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_EXPIRY = '7d'; // Token 有效期 7 天
const DB_PATH = path.join(__dirname, 'data.json');

const app = express();

// ======================== 中间件 ========================
app.use(cors());
// 增大请求体限制以支持 base64 签名图片
app.use(express.json({ limit: '10mb' }));
// 托管当前目录的静态文件（index.html 等）
app.use(express.static(__dirname));

// ======================== 数据库操作（JSON 文件） ========================

/** 读取数据库 */
function readDB() {
  try {
    if (fs.existsSync(DB_PATH)) {
      const raw = fs.readFileSync(DB_PATH, 'utf8');
      const data = JSON.parse(raw);
      return {
        users: data.users || [],
        rooms: data.rooms || []
      };
    }
  } catch (e) {
    console.error('⚠ 数据库读取失败，将创建新数据库:', e.message);
  }
  return { users: [], rooms: [] };
}

/** 写入数据库（原子操作：先写临时文件再重命名） */
function writeDB(data) {
  const tmp = DB_PATH + '.tmp.' + Date.now();
  try {
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
    // Windows 上 renameSync 可能因文件已存在而失败
    if (fs.existsSync(DB_PATH)) {
      fs.unlinkSync(DB_PATH);
    }
    fs.renameSync(tmp, DB_PATH);
  } catch (e) {
    console.error('⚠ 数据库写入失败:', e.message);
    // 清理临时文件
    try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch (_) {}
    throw e;
  }
}

/** 查找用户（按用户名） */
function findUserByUsername(username) {
  const db = readDB();
  return db.users.find(u => u.username === username) || null;
}

/** 查找用户（按ID） */
function findUserById(userId) {
  const db = readDB();
  return db.users.find(u => u.id === userId) || null;
}

/** 查找房间（按ID） */
function findRoomById(roomId) {
  const db = readDB();
  return db.rooms.find(r => r.id === roomId) || null;
}

/** 查找房间（按邀请码） */
function findRoomByCode(code) {
  const db = readDB();
  return db.rooms.find(r => r.code === code) || null;
}

/** 生成不重复的4位房间码 */
function generateRoomCode() {
  const db = readDB();
  const existingCodes = new Set(db.rooms.map(r => r.code));
  let code, attempts = 0;
  do {
    code = String(Math.floor(Math.random() * 9000) + 1000);
    attempts++;
    if (attempts > 1000) {
      throw new Error('无法生成唯一房间码，请清理旧数据');
    }
  } while (existingCodes.has(code));
  return code;
}

// ======================== JWT 认证中间件 ========================

function authRequired(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: '请先登录' });
  }
  try {
    const decoded = jwt.verify(header.slice(7), JWT_SECRET);
    req.userId = decoded.userId;
    req.username = decoded.username;
    next();
  } catch (e) {
    return res.status(401).json({ error: '登录已过期，请重新登录' });
  }
}

// ======================== API 路由 ========================

// ---------- 用户认证 ----------

/**
 * POST /api/register
 * 注册新用户
 * Body: { username: string, password: string }
 */
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;

    // 校验输入
    if (!username || !password) {
      return res.status(400).json({ error: '用户名和密码不能为空' });
    }
    if (username.length < 2 || username.length > 20) {
      return res.status(400).json({ error: '用户名需要 2-20 个字符' });
    }
    if (password.length < 4 || password.length > 50) {
      return res.status(400).json({ error: '密码需要 4-50 个字符' });
    }
    if (!/^[a-zA-Z0-9_一-龥]+$/.test(username)) {
      return res.status(400).json({ error: '用户名只能包含中英文、数字和下划线' });
    }

    // 检查用户名是否已存在
    if (findUserByUsername(username)) {
      return res.status(409).json({ error: '该用户名已被注册' });
    }

    // 创建用户
    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: crypto.randomUUID(),
      username: username,
      password: hashedPassword,
      createdAt: Date.now()
    };

    const db = readDB();
    db.users.push(newUser);
    writeDB(db);

    // 签发 JWT
    const token = jwt.sign(
      { userId: newUser.id, username: newUser.username },
      JWT_SECRET,
      { expiresIn: TOKEN_EXPIRY }
    );

    console.log(`✅ 新用户注册: ${username} (${newUser.id})`);
    res.status(201).json({
      token,
      user: { id: newUser.id, username: newUser.username }
    });
  } catch (e) {
    console.error('注册错误:', e);
    res.status(500).json({ error: '服务器错误，请重试' });
  }
});

/**
 * POST /api/login
 * 用户登录
 * Body: { username: string, password: string }
 */
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: '用户名和密码不能为空' });
    }

    const user = findUserByUsername(username);
    if (!user) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }

    // 签发 JWT
    const token = jwt.sign(
      { userId: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: TOKEN_EXPIRY }
    );

    console.log(`🔑 用户登录: ${username}`);
    res.json({
      token,
      user: { id: user.id, username: user.username }
    });
  } catch (e) {
    console.error('登录错误:', e);
    res.status(500).json({ error: '服务器错误，请重试' });
  }
});

/**
 * GET /api/me
 * 获取当前登录用户信息
 */
app.get('/api/me', authRequired, (req, res) => {
  const user = findUserById(req.userId);
  if (!user) {
    return res.status(404).json({ error: '用户不存在' });
  }
  res.json({ user: { id: user.id, username: user.username } });
});

// ---------- 房间管理 ----------

/**
 * POST /api/rooms
 * 创建新活动房间
 * Body: { name: string }
 */
app.post('/api/rooms', authRequired, (req, res) => {
  try {
    const { name } = req.body;

    if (!name || name.trim().length === 0) {
      return res.status(400).json({ error: '活动名称不能为空' });
    }
    if (name.trim().length > 30) {
      return res.status(400).json({ error: '活动名称不能超过30个字' });
    }

    const code = generateRoomCode();
    const newRoom = {
      id: crypto.randomUUID(),
      code: code,
      name: name.trim(),
      creatorId: req.userId,
      creatorName: req.username,
      memberIds: [req.userId],    // 创建者自动成为成员
      signatures: [],
      createdAt: Date.now()
    };

    const db = readDB();
    db.rooms.push(newRoom);
    writeDB(db);

    console.log(`🏠 房间创建: "${newRoom.name}" 邀请码 ${code} by ${req.username}`);
    res.status(201).json({ room: sanitizeRoom(newRoom, req.userId) });
  } catch (e) {
    console.error('创建房间错误:', e);
    res.status(500).json({ error: '创建失败，请重试' });
  }
});

/**
 * GET /api/rooms
 * 获取用户参与的所有房间
 */
app.get('/api/rooms', authRequired, (req, res) => {
  try {
    const db = readDB();
    const myRooms = db.rooms
      .filter(r => r.memberIds.includes(req.userId))
      .map(r => sanitizeRoom(r, req.userId))
      .sort((a, b) => b.createdAt - a.createdAt);
    res.json({ rooms: myRooms });
  } catch (e) {
    console.error('获取房间列表错误:', e);
    res.status(500).json({ error: '获取失败，请重试' });
  }
});

/**
 * GET /api/rooms/:id
 * 获取单个房间详情（需是成员）
 */
app.get('/api/rooms/:id', authRequired, (req, res) => {
  try {
    const room = findRoomById(req.params.id);
    if (!room) {
      return res.status(404).json({ error: '房间不存在' });
    }
    if (!room.memberIds.includes(req.userId)) {
      return res.status(403).json({ error: '你不是该房间的成员' });
    }
    res.json({ room: sanitizeRoom(room, req.userId) });
  } catch (e) {
    console.error('获取房间详情错误:', e);
    res.status(500).json({ error: '获取失败，请重试' });
  }
});

/**
 * POST /api/rooms/join
 * 通过邀请码加入房间
 * Body: { code: string }
 */
app.post('/api/rooms/join', authRequired, (req, res) => {
  try {
    const { code } = req.body;

    if (!code || !/^\d{4}$/.test(code)) {
      return res.status(400).json({ error: '请输入4位房间码' });
    }

    const room = findRoomByCode(code);
    if (!room) {
      return res.status(404).json({ error: '房间不存在，请检查房间码' });
    }

    // 如果已是成员，直接返回
    if (room.memberIds.includes(req.userId)) {
      return res.json({ room: sanitizeRoom(room, req.userId), alreadyMember: true });
    }

    // 加入房间
    const db = readDB();
    const roomInDB = db.rooms.find(r => r.id === room.id);
    roomInDB.memberIds.push(req.userId);
    writeDB(db);

    console.log(`🚪 ${req.username} 加入了房间 "${room.name}" (${code})`);
    res.json({ room: sanitizeRoom(roomInDB, req.userId) });
  } catch (e) {
    console.error('加入房间错误:', e);
    res.status(500).json({ error: '加入失败，请重试' });
  }
});

/**
 * DELETE /api/rooms/:id
 * 删除房间（仅创建者）
 */
app.delete('/api/rooms/:id', authRequired, (req, res) => {
  try {
    const room = findRoomById(req.params.id);
    if (!room) {
      return res.status(404).json({ error: '房间不存在' });
    }
    if (room.creatorId !== req.userId) {
      return res.status(403).json({ error: '仅创建者可删除房间' });
    }

    const db = readDB();
    db.rooms = db.rooms.filter(r => r.id !== room.id);
    writeDB(db);

    console.log(`🗑 房间已删除: "${room.name}"`);
    res.json({ success: true });
  } catch (e) {
    console.error('删除房间错误:', e);
    res.status(500).json({ error: '删除失败，请重试' });
  }
});

// ---------- 签名管理 ----------

/**
 * POST /api/rooms/:id/signatures
 * 提交签名（需是房间成员）
 * Body: { handWriteData: string (base64), message: string }
 */
app.post('/api/rooms/:id/signatures', authRequired, (req, res) => {
  try {
    const room = findRoomById(req.params.id);
    if (!room) {
      return res.status(404).json({ error: '房间不存在' });
    }
    if (!room.memberIds.includes(req.userId)) {
      return res.status(403).json({ error: '请先加入该房间' });
    }

    const { handWriteData, message } = req.body;

    if (!handWriteData) {
      return res.status(400).json({ error: '签名不能为空' });
    }

    // 限制 base64 数据大小（约 300KB 以内）
    if (handWriteData.length > 400000) {
      return res.status(400).json({ error: '签名图片过大，请重新绘制' });
    }

    const msg = (message || '').trim();
    if (msg.length > 100) {
      return res.status(400).json({ error: '留言不能超过100字' });
    }

    // 检查用户是否已签名（一人一签，新签名替换旧签名）
    const db = readDB();
    const roomInDB = db.rooms.find(r => r.id === room.id);
    const existingIdx = roomInDB.signatures.findIndex(s => s.userId === req.userId);

    const newSig = {
      id: crypto.randomUUID(),
      userId: req.userId,
      nickName: req.username,
      handWriteData: handWriteData,
      message: msg,
      createdAt: Date.now()
    };

    if (existingIdx >= 0) {
      // 更新已有签名
      newSig.id = roomInDB.signatures[existingIdx].id; // 保留原ID
      roomInDB.signatures[existingIdx] = newSig;
      console.log(`✏ ${req.username} 更新了签名 in "${room.name}"`);
    } else {
      // 新签名
      roomInDB.signatures.push(newSig);
      console.log(`✍ ${req.username} 提交了签名 in "${room.name}"`);
    }

    writeDB(db);

    res.status(201).json({
      signature: newSig,
      isUpdate: existingIdx >= 0
    });
  } catch (e) {
    console.error('提交签名错误:', e);
    res.status(500).json({ error: '提交失败，请重试' });
  }
});

/**
 * GET /api/rooms/:id/signatures
 * 获取房间所有签名（需是成员）
 */
app.get('/api/rooms/:id/signatures', authRequired, (req, res) => {
  try {
    const room = findRoomById(req.params.id);
    if (!room) {
      return res.status(404).json({ error: '房间不存在' });
    }
    if (!room.memberIds.includes(req.userId)) {
      return res.status(403).json({ error: '请先加入该房间' });
    }

    // 按时间正序排列（先签的在前面）
    const sigs = room.signatures.slice().sort((a, b) => a.createdAt - b.createdAt);
    res.json({ signatures: sigs, total: sigs.length });
  } catch (e) {
    console.error('获取签名列表错误:', e);
    res.status(500).json({ error: '获取失败，请重试' });
  }
});

// ======================== 辅助函数 ========================

/**
 * 清理房间数据返回给客户端
 * - 不暴露其他用户的 userId
 * - 标注当前用户是否为创建者
 */
function sanitizeRoom(room, currentUserId) {
  return {
    id: room.id,
    code: room.code,
    name: room.name,
    creatorName: room.creatorName,
    isCreator: room.creatorId === currentUserId,
    memberCount: room.memberIds.length,
    signatureCount: room.signatures.length,
    // 签名中移除敏感 userId，但保留用于前端判断"我的签名"
    signatures: room.signatures.map(s => ({
      id: s.id,
      nickName: s.nickName,
      handWriteData: s.handWriteData,
      message: s.message,
      createdAt: s.createdAt,
      isMine: s.userId === currentUserId
    })),
    createdAt: room.createdAt
  };
}

// ======================== 全局错误处理 ========================

app.use((err, req, res, _next) => {
  console.error('⚠ 未捕获错误:', err);
  res.status(500).json({ error: '服务器内部错误' });
});

// ======================== 启动服务器 ========================

app.listen(PORT, () => {
  console.log('');
  console.log('╔══════════════════════════════════════════╗');
  console.log('║   🎉 活动签名纪念册 - 服务器已启动      ║');
  console.log('║══════════════════════════════════════════║');
  console.log('║   地址: http://localhost:' + String(PORT).padEnd(18) + '║');
  console.log('║   数据: ' + DB_PATH.padEnd(32) + '║');
  console.log('║══════════════════════════════════════════║');
  console.log('║   按 Ctrl+C 停止服务器                  ║');
  console.log('╚══════════════════════════════════════════╝');
  console.log('');
});
