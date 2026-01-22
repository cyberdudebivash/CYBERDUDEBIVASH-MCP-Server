// frontend/app/page.tsx
// © 2026 CYBERDUDEBIVASH – All Rights Reserved

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export default function Home() {
  return (
    <div className="container mx-auto p-8">
      <h1 className="text-4xl font-bold mb-8 text-red-600">
        CYBERDUDEBIVASH MCP Server Dashboard
      </h1>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle>Active Agents</CardTitle>
          </CardHeader>
          <CardContent>
            <p>5 agents running • 42 tasks queued</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Threat Summary</CardTitle>
          </CardHeader>
          <CardContent>
            <p>High-risk alerts: 3 • Medium: 12 • Low: 45</p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}