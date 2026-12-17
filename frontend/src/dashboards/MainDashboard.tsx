import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

export const MainDashboard: React.FC = () => {
  const { user } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  const isPersonal = user.role === 'INDIVIDUAL_USER' || user.role === 'EMPLOYEE';
  return <Navigate to={isPersonal ? '/personal' : '/enterprise'} replace />;
};
