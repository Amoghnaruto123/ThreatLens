"use client";

import { useEffect, useRef, useState } from "react";
import { wsTicket } from "./api";

export type RealtimeMessage = {
  channel: string;
  at: string;
  data: Record<string, unknown>;
};

const WS_URL = process.env.NEXT_PUBLIC_WS_URL ?? "ws://127.0.0.1:8001/api/v1/ws";

export function useRealtime(channels: string[], onMessage: (m: RealtimeMessage) => void): boolean {
  const [connected, setConnected] = useState(false);
  const handler = useRef(onMessage);
  const key = channels.join(",");

  useEffect(() => {
    handler.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let stopped = false;
    let attempt = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const retry = () => {
      if (stopped) return;
      attempt = Math.min(attempt + 1, 6);
      timer = setTimeout(() => void open(), 1000 * 2 ** (attempt - 1));
    };

    const open = async () => {
      if (stopped) return;
      let ticket: string;
      try {
        ticket = await wsTicket();
      } catch {
        retry();
        return;
      }
      if (stopped) return;
      socket = new WebSocket(WS_URL);
      socket.onopen = () => socket?.send(JSON.stringify({ ticket }));
      socket.onmessage = (event) => {
        let msg: { type?: string; channel?: string; at?: string; data?: Record<string, unknown> };
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        if (msg.type === "welcome") {
          attempt = 0;
          setConnected(true);
          if (key) socket?.send(JSON.stringify({ subscribe: key.split(",") }));
          return;
        }
        if (msg.channel && msg.data) {
          handler.current({ channel: msg.channel, at: msg.at ?? "", data: msg.data });
        }
      };
      socket.onclose = () => {
        setConnected(false);
        retry();
      };
    };

    void open();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      socket?.close();
    };
  }, [key]);

  return connected;
}
