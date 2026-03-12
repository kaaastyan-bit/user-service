import jwt from 'jsonwebtoken';
import { User } from '../models/User';
import { IRegisterRequest, ILoginRequest, UserRole, UserStatus } from '../types';

export class AuthService {
  static generateToken(userId: string, email: string, role: UserRole): string {
    // Исправлено: явно указываем, что JWT_SECRET существует
    const secret = process.env.JWT_SECRET as string;
    return jwt.sign(
      { userId, email, role },
      secret,
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );
  }

  static async register(userData: IRegisterRequest) {
    try {
      // Проверяем, существует ли пользователь
      const existingUser = await User.findOne({ email: userData.email });
      if (existingUser) {
        throw new Error('User with this email already exists');
      }

      // Создаем нового пользователя
      const user = new User({
        ...userData,
        role: UserRole.USER,
        status: UserStatus.ACTIVE
      });

      await user.save();

      // Генерируем токен
      const token = this.generateToken(user.id, user.email, user.role);

      return {
        user: {
          id: user.id,
          fullName: user.fullName,
          email: user.email,
          role: user.role,
          status: user.status
        },
        token
      };
    } catch (error) {
      throw error;
    }
  }

  static async login(credentials: ILoginRequest) {
    try {
      // Ищем пользователя по email
      const user = await User.findOne({ email: credentials.email });
      if (!user) {
        throw new Error('Invalid email or password');
      }

      // Проверяем статус
      if (user.status === UserStatus.INACTIVE) {
        throw new Error('Account is blocked. Please contact administrator.');
      }

      // Проверяем пароль
      const isPasswordValid = await user.comparePassword(credentials.password);
      if (!isPasswordValid) {
        throw new Error('Invalid email or password');
      }

      // Генерируем токен
      const token = this.generateToken(user.id, user.email, user.role);

      return {
        user: {
          id: user.id,
          fullName: user.fullName,
          email: user.email,
          role: user.role,
          status: user.status
        },
        token
      };
    } catch (error) {
      throw error;
    }
  }
}