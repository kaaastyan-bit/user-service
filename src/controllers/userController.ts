import { Request, Response } from 'express';
import { User } from '../models/User';
import { AuthService } from '../services/authService';
import { UserRole, UserStatus } from '../types';

export class UserController {
  // 1. Register user
  static async register(req: Request, res: Response) {
    try {
      const result = await AuthService.register(req.body);
      res.status(201).json(result);
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  // 2. Login user
  static async login(req: Request, res: Response) {
    try {
      const result = await AuthService.login(req.body);
      res.json(result);
    } catch (error: any) {
      res.status(401).json({ error: error.message });
    }
  }

  // 3. Get user by ID
  static async getUserById(req: Request, res: Response) {
    try {
      const user = await User.findById(req.params.id).select('-password');
      
      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }

      res.json(user);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  // 4. Get all users (admin only)
  static async getAllUsers(req: Request, res: Response) {
    try {
      const users = await User.find().select('-password');
      res.json(users);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  // 5. Block/Unblock user
  static async toggleUserStatus(req: Request, res: Response) {
    try {
      const { id } = req.params;
      const user = await User.findById(id);

      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }

      // Toggle status
      user.status = user.status === UserStatus.ACTIVE 
        ? UserStatus.INACTIVE 
        : UserStatus.ACTIVE;

      await user.save();

      res.json({
        message: `User ${user.status === UserStatus.ACTIVE ? 'activated' : 'blocked'} successfully`,
        user: {
          id: user.id,
          fullName: user.fullName,
          email: user.email,
          status: user.status
        }
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  // Create admin user (utility function)
  static async createAdminUser() {
    try {
      const adminExists = await User.findOne({ role: UserRole.ADMIN });
      
      if (!adminExists) {
        const admin = new User({
          fullName: 'Admin User',
          birthDate: '1990-01-01',
          email: 'admin@example.com',
          password: 'admin123',
          role: UserRole.ADMIN,
          status: UserStatus.ACTIVE
        });
        
        await admin.save();
        console.log('Admin user created successfully');
      }
    } catch (error) {
      console.error('Error creating admin user:', error);
    }
  }
}