import { api } from './api';

export interface NotificationItem {
  id: number;
  title: string;
  message: string;
  severity: string;
  is_read: boolean;
  created_at: string;
}

export const notificationService = {
  list: () => api.get<NotificationItem[]>('/api/notifications/'),
  markRead: (id: number) => api.patch<NotificationItem>(`/api/notifications/${id}/read`, {}),
};
