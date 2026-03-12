import { Router } from 'express';
import { UserController } from '../controllers/userController';
import { authenticate, authorizeAdmin, authorizeSelfOrAdmin } from '../middleware/auth';
import { validateRegistration, validateLogin } from '../utils/validation';

const router = Router();

// Public routes
router.post('/register', validateRegistration, UserController.register);
router.post('/login', validateLogin, UserController.login);

// Protected routes
router.get('/users/:id', authenticate, authorizeSelfOrAdmin, UserController.getUserById);
router.get('/users', authenticate, authorizeAdmin, UserController.getAllUsers);
router.patch('/users/:id/status', authenticate, authorizeSelfOrAdmin, UserController.toggleUserStatus);

export default router;