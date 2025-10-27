import http from "http";
import { WebSocketServer, WebSocket } from "ws";
import jwt from "jsonwebtoken";

const server = http.createServer();

const wss = new WebSocketServer({ server });

const JWT_SECRET = process.env.JWT_SECRET || "my-secret";
const PORT = process.env.WS_PORT || 4000;

const clients = new Map<string, WebSocket>();

interface WSData {
  deviceId?: string;
  command?: string;
  sensorData?: any;
  token?: string;
}

function verifyToken(token?: string): boolean {
  if (!token) return false;

  try {
    jwt.verify(token, JWT_SECRET);
    return true;
  } catch {
    return false;
  }
}

wss.on("connection", (ws: WebSocket, req) => {
  console.log("Client Connected");

  ws.on("message", async (msg) => {
    let data: WSData;
    try {
      data = JSON.parse(msg.toString());
    } catch (error) {
      ws.send(JSON.stringify({ error: "Invalid JSON" }));
      return;
    }

    if (data.token && !verifyToken(data.token)) {
      ws.send(JSON.stringify({ error: "Unauthorized" }));
      ws.close();
      return;
    }

    // Register device connection

    if (data.deviceId && !clients.has(data.deviceId)) {
      clients.set(data.deviceId, ws);
      (ws as any).deviceId = data.deviceId;
    }

    // Relay sensor data from device to ALL except sender
    if (data.sensorData && data.deviceId) {
      console.log(`Device ${data.deviceId} sent sensorData`, data.sensorData);

      // Broadcast to all except sender
      clients.forEach((clientWs, id) => {
        if (clientWs !== ws && clientWs.readyState === WebSocket.OPEN) {
          clientWs.send(
            JSON.stringify({
              deviceId: data.deviceId,
              sensorData: data.sensorData,
            })
          );
        }
      });
    }

    // Send command from frontend to device
    if (data.command && data.deviceId) {
      const clientWs = clients.get(data.deviceId);
      if (clientWs && clientWs.readyState === WebSocket.OPEN) {
        clientWs.send(JSON.stringify({ command: data.command }));
      }
    }

    ws.on("close", () => {
      const deviceId = (ws as any).deviceId;
      if (deviceId) clients.delete(deviceId);
      console.log("Client disconnected");
    });
  });
});

server.listen(PORT, () => {
  console.log(`WebSocket server running on port ${PORT}`);
});
