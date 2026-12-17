import { api } from './api';

export interface UserProfile {
  id: number;
  email: string;
  full_name: string;
  role: 'SUPER_ADMIN' | 'ORGANIZATION_ADMIN' | 'SECURITY_ANALYST' | 'EMPLOYEE' | 'INDIVIDUAL_USER';
  organization_id: number | null;
  is_active: boolean;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export const authService = {
  login: (email: string, password: string) =>
    api.post<AuthResponse>('/api/auth/login', { email, password }),
  register: (email: string, full_name: string, password: string, role = 'INDIVIDUAL_USER') =>
    api.post<AuthResponse>('/api/auth/register', { email, full_name, password, role }),
  me: () => api.get<UserProfile>('/api/auth/me'),
};
