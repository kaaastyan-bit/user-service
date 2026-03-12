import express, { Request, Response, NextFunction } from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  console.log(`📢 ${req.method} ${req.url}`);
  next();
});

// Добавьте тестовый маршрут в корне
app.get('/', (req, res) => {
  res.json({ message: 'Server is running!' });
});

// ============ ENUMS ============
enum UserRole {
  ADMIN = 'admin',
  USER = 'user'
}

enum UserStatus {
  ACTIVE = 'active',
  INACTIVE = 'inactive'
}

// ============ SCHEMA ============
const userSchema = new mongoose.Schema(
  {
    fullName: {
      type: String,
      required: [true, 'Full name is required'],
      trim: true,
    },
    birthDate: {
      type: Date,
      required: [true, 'Birth date is required'],
    },
    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^\S+@\S+\.\S+$/, 'Please enter a valid email'],
    },
    password: {
      type: String,
      required: [true, 'Password is required'],
      minlength: [6, 'Password must be at least 6 characters'],
    },
    role: {
      type: String,
      enum: Object.values(UserRole),
      default: UserRole.USER,
    },
    status: {
      type: String,
      enum: Object.values(UserStatus),
      default: UserStatus.ACTIVE,
    },
  },
  {
    timestamps: true,
  }
);

// Хеширование пароля перед сохранением
userSchema.pre('save', async function(next) {
  try {
    if (!this.isModified('password')) {
      return next();
    }
    
    const salt = await bcrypt.genSalt(parseInt(process.env.BCRYPT_ROUNDS || '10'));
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (error: any) {
    next(error);
  }
});

// Метод для сравнения пароля
userSchema.methods.comparePassword = async function(candidatePassword: string): Promise<boolean> {
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model('User', userSchema);

// ============ TYPES ============
interface AuthRequest extends Request {
  user?: {
    userId: string;
    email: string;
    role: UserRole;
  };
}

// ============ MIDDLEWARE ============
const authenticate = async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) {
      throw new Error();
    }

    const secret = process.env.JWT_SECRET || 'default_secret';
    const decoded = jwt.verify(token, secret) as { userId: string; email: string; role: UserRole };
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Please authenticate' });
  }
};

const authorizeAdmin = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (req.user?.role !== UserRole.ADMIN) {
    return res.status(403).json({ error: 'Access denied. Admin only.' });
  }
  next();
};

const authorizeSelfOrAdmin = (req: AuthRequest, res: Response, next: NextFunction) => {
  const userId = req.params.id;
  if (req.user?.role === UserRole.ADMIN || req.user?.userId === userId) {
    return next();
  }
  res.status(403).json({ error: 'Access denied. You can only access your own data.' });
};

// ============ VALIDATION ============
const validateRegistration = (req: Request, res: Response, next: NextFunction) => {
  const { fullName, birthDate, email, password } = req.body;
  const errors: string[] = [];

  if (!fullName) errors.push('Full name is required');
  if (!birthDate) errors.push('Birth date is required');
  if (!email) errors.push('Email is required');
  if (!password) errors.push('Password is required');
  if (password && password.length < 6) {
    errors.push('Password must be at least 6 characters');
  }

  if (errors.length > 0) {
    return res.status(400).json({ errors });
  }

  next();
};

const validateLogin = (req: Request, res: Response, next: NextFunction) => {
  const { email, password } = req.body;
  const errors: string[] = [];

  if (!email) errors.push('Email is required');
  if (!password) errors.push('Password is required');

  if (errors.length > 0) {
    return res.status(400).json({ errors });
  }

  next();
};

// ============ ROUTES ============
// 1. Регистрация
app.post('/api/register', validateRegistration, async (req: Request, res: Response) => {
  try {
    const { fullName, birthDate, email, password } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'User with this email already exists' });
    }

    const user = new User({
      fullName,
      birthDate: new Date(birthDate),
      email,
      password,
      role: UserRole.USER,
      status: UserStatus.ACTIVE
    });

    await user.save();

    const token = jwt.sign(
      { userId: user._id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'default_secret',
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    res.status(201).json({
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        role: user.role,
        status: user.status
      },
      token
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 2. Авторизация
app.post('/api/login', validateLogin, async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (user.status === UserStatus.INACTIVE) {
      return res.status(403).json({ error: 'Account is blocked. Please contact administrator.' });
    }

    const isPasswordValid = await (user as any).comparePassword(password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { userId: user._id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'default_secret',
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    res.json({
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        role: user.role,
        status: user.status
      },
      token
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// 3. Получение пользователя по ID
app.get('/api/users/:id', authenticate, authorizeSelfOrAdmin, async (req: AuthRequest, res: Response) => {
  try {
    const user = await User.findById(req.params.id).select('-password');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json(user);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// 4. Получение всех пользователей (только админ)
app.get('/api/users', authenticate, authorizeAdmin, async (req: Request, res: Response) => {
  try {
    const users = await User.find().select('-password');
    res.json(users);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// 5. Блокировка/разблокировка пользователя
app.patch('/api/users/:id/status', authenticate, authorizeSelfOrAdmin, async (req: AuthRequest, res: Response) => {
  try {
    const user = await User.findById(req.params.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    user.status = user.status === UserStatus.ACTIVE ? UserStatus.INACTIVE : UserStatus.ACTIVE;
    await user.save();

    res.json({
      message: `User ${user.status === UserStatus.ACTIVE ? 'activated' : 'blocked'} successfully`,
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        status: user.status
      }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Health check
app.get('/health', (req: Request, res: Response) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// ============ ЗАПУСК СЕРВЕРА ============
const startServer = async () => {
  try {
    // Подключение к MongoDB
    const mongoUri = process.env.MONGODB_URI || 'mongodb://localhost:27017/user-service';
    await mongoose.connect(mongoUri);
    console.log('✅ MongoDB Connected');

    // Создание админа при первом запуске
    const adminExists = await User.findOne({ role: UserRole.ADMIN });
    if (!adminExists) {
      await User.create({
        fullName: 'Admin User',
        birthDate: new Date('1990-01-01'),
        email: 'admin@example.com',
        password: 'admin123',
        role: UserRole.ADMIN,
        status: UserStatus.ACTIVE
      });
      console.log('✅ Admin user created');
      console.log('   📧 Email: admin@example.com');
      console.log('   🔑 Password: admin123');
    }

    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
      console.log(`🚀 Server is running on port ${PORT}`);
      console.log(`📝 API available at http://localhost:${PORT}/api`);
    });
  } catch (error) {
    console.error('❌ Failed to start server:', error);
    process.exit(1);
  }
};

startServer();