export interface LiveAlertMessage {
  type: string;
  id?: number;
  title: string;
  message: string;
  severity: string;
}

export function connectAlertSocket(onMessage: (msg: LiveAlertMessage) => void): () => void {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/alerts`;
  let socket: WebSocket | null = null;
  let closed = false;

  try {
    socket = new WebSocket(wsUrl);
    socket.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data) as LiveAlertMessage;
        onMessage(data);
      } catch {
        // ignore non-json
      }
    };
  } catch {
    // ignore in offline/test env
  }

  return () => {
    closed = true;
    if (socket && !closed) {
      socket.close();
    } else if (socket && socket.readyState === WebSocket.OPEN) {
      socket.close();
    }
  };
}
