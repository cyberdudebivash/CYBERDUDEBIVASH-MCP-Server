// frontend/components/ThreatDashboard.tsx
// © 2026 CYBERDUDEBIVASH Ecosystem – All Rights Reserved

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts';

const dummyData = [
  { name: '00:00', alerts: 12, anomalies: 2 },
  { name: '04:00', alerts: 19, anomalies: 5 },
  { name: '08:00', alerts: 3, anomalies: 1 },
  { name: '12:00', alerts: 5, anomalies: 3 },
  { name: '16:00', alerts: 2, anomalies: 0 },
  { name: '20:00', alerts: 3, anomalies: 2 },
  { name: '24:00', alerts: 15, anomalies: 4 },
];

export default function ThreatDashboard() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Real-Time Threat Metrics (24h)</CardTitle>
      </CardHeader>
      <CardContent>
        <div style={{ width: '100%', height: 400 }}>
          <ResponsiveContainer>
            <BarChart data={dummyData}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="name" />
              <YAxis />
              <Tooltip />
              <Legend />
              <Bar dataKey="alerts" fill="#d32f2f" name="Threat Alerts" />
              <Bar dataKey="anomalies" fill="#1976d2" name="Anomalies Detected" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </CardContent>
    </Card>
  );
}