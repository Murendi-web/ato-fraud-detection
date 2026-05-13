import React, { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import { BarChart, Bar, LineChart, Line, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts';

const API_URL = 'http://localhost:8000';

export default function Dashboard() {
  const [results, setResults] = useState([]);
  const [stats, setStats] = useState({
    totalRequests: 0,
    allowCount: 0,
    challengeCount: 0,
    blockCount: 0,
    avgLatency: 0,
    avgScore: 0,
  });
  const [loading, setLoading] = useState(false);
  const [testMode, setTestMode] = useState('normal');

  // Test payloads
  const testPayloads = {
    normal: {
      user_id: 'usr_alice',
      session_id: 'sess_' + Math.random().toString(36).slice(2, 9),
      ip_address: '203.0.113.42',
      user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
      failed_attempts: 0,
      typing_speed_cps: 3.8,
      mouse_entropy: 0.72,
      time_to_submit_ms: 4200,
    },
    suspicious: {
      user_id: 'usr_bob',
      session_id: 'sess_' + Math.random().toString(36).slice(2, 9),
      ip_address: '185.220.101.34',
      user_agent: 'Mozilla/5.0 (Windows NT 10.0)',
      failed_attempts: 3,
      typing_speed_cps: 10.5,
      mouse_entropy: 0.15,
      time_to_submit_ms: 1200,
    },
    attack: {
      user_id: 'usr_charlie',
      session_id: 'sess_' + Math.random().toString(36).slice(2, 9),
      ip_address: '185.220.101.34',
      user_agent: 'curl/7.68.0',
      failed_attempts: 7,
      typing_speed_cps: 15.2,
      mouse_entropy: 0.04,
      time_to_submit_ms: 450,
    },
  };

  const scoreLogin = useCallback(async (payload) => {
    try {
      setLoading(true);
      const response = await axios.post(`${API_URL}/score`, payload);
      const result = response.data;

      // Add to results
      setResults((prev) => [
        {
          id: result.event_id,
          decision: result.decision,
          score: result.final_score,
          latency: result.latency_total_ms,
          user: result.user_id,
          timestamp: new Date().toLocaleTimeString(),
          rules: result.rule_hits.length,
        },
        ...prev,
      ].slice(0, 20)); // Keep last 20

      // Update stats
      setStats((prev) => {
        const newStats = { ...prev, totalRequests: prev.totalRequests + 1 };
        if (result.decision === 'ALLOW') newStats.allowCount += 1;
        else if (result.decision === 'CHALLENGE') newStats.challengeCount += 1;
        else if (result.decision === 'BLOCK') newStats.blockCount += 1;
        newStats.avgLatency = (prev.avgLatency * prev.totalRequests + result.latency_total_ms) / newStats.totalRequests;
        newStats.avgScore = (prev.avgScore * prev.totalRequests + result.final_score) / newStats.totalRequests;
        return newStats;
      });
    } catch (error) {
      console.error('Scoring error:', error.message);
      alert('Failed to score login: ' + error.message);
    } finally {
      setLoading(false);
    }
  }, []);

  // Auto-score on test mode change
  useEffect(() => {
    if (testMode && testPayloads[testMode]) {
      setTimeout(() => {
        scoreLogin(testPayloads[testMode]);
      }, 300);
    }
  }, [testMode, scoreLogin]);

  const decisionColors = {
    ALLOW: '#10b981',
    CHALLENGE: '#f59e0b',
    BLOCK: '#ef4444',
  };

  const pieData = [
    { name: 'ALLOW', value: stats.allowCount, color: decisionColors.ALLOW },
    { name: 'CHALLENGE', value: stats.challengeCount, color: decisionColors.CHALLENGE },
    { name: 'BLOCK', value: stats.blockCount, color: decisionColors.BLOCK },
  ];

  const latencyData = results.slice(0, 10).reverse().map((r, i) => ({
    time: i,
    latency: r.latency,
  }));

  const scoreData = results.slice(0, 10).reverse().map((r, i) => ({
    time: i,
    score: r.score,
  }));

  return (
    <div className="min-h-screen bg-slate-900 text-slate-100 p-8">
      {/* Header */}
      <div className="mb-8">
        <h1 className="text-3xl font-bold text-cyan-400">ATO Fraud Detection</h1>
        <p className="text-slate-400 mt-2">Real-time Account Takeover Detection Dashboard</p>
      </div>

      {/* Controls */}
      <div className="mb-8 bg-slate-800 p-6 rounded-lg border border-slate-700">
        <h2 className="text-lg font-semibold mb-4">Test Scenarios</h2>
        <div className="flex gap-4 flex-wrap">
          {Object.keys(testPayloads).map((mode) => (
            <button
              key={mode}
              onClick={() => setTestMode(mode)}
              disabled={loading}
              className={`px-6 py-3 rounded font-semibold transition-all ${
                testMode === mode
                  ? 'bg-cyan-600 text-white'
                  : 'bg-slate-700 hover:bg-slate-600 text-slate-200'
              } disabled:opacity-50`}
            >
              {mode === 'normal' && '🟢 Normal Login'}
              {mode === 'suspicious' && '🟡 Suspicious'}
              {mode === 'attack' && '🔴 ATO Attack'}
            </button>
          ))}
          <button
            onClick={() => scoreLogin(testPayloads[testMode])}
            disabled={loading}
            className="px-6 py-3 bg-purple-600 hover:bg-purple-700 rounded font-semibold disabled:opacity-50"
          >
            {loading ? '⏳ Scoring...' : '🎲 Score Now'}
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
        <StatCard
          title="Total Requests"
          value={stats.totalRequests}
          icon="📊"
        />
        <StatCard
          title="ALLOW"
          value={stats.allowCount}
          icon="✅"
          color="green"
        />
        <StatCard
          title="CHALLENGE"
          value={stats.challengeCount}
          icon="⚠️"
          color="yellow"
        />
        <StatCard
          title="BLOCK"
          value={stats.blockCount}
          icon="🚫"
          color="red"
        />
      </div>

      {/* Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">
        <StatCard
          title="Avg Latency"
          value={`${stats.avgLatency.toFixed(2)}ms`}
          icon="⏱️"
          color="blue"
        />
        <StatCard
          title="Avg Risk Score"
          value={`${stats.avgScore.toFixed(0)}/100`}
          icon="📈"
          color="purple"
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-8">
        {/* Decision Distribution */}
        <div className="bg-slate-800 p-6 rounded-lg border border-slate-700">
          <h3 className="text-lg font-semibold mb-4">Decision Distribution</h3>
          {stats.totalRequests > 0 ? (
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ name, value }) => `${name}: ${value}`}
                  outerRadius={80}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {pieData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-80 flex items-center justify-center text-slate-400">
              Score some logins to see data
            </div>
          )}
        </div>

        {/* Latency Trend */}
        <div className="bg-slate-800 p-6 rounded-lg border border-slate-700">
          <h3 className="text-lg font-semibold mb-4">P99 Latency Trend (ms)</h3>
          {latencyData.length > 0 ? (
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={latencyData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#404854" />
                <XAxis dataKey="time" stroke="#94a3b8" />
                <YAxis stroke="#94a3b8" />
                <Tooltip
                  contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569' }}
                />
                <Line
                  type="monotone"
                  dataKey="latency"
                  stroke="#06b6d4"
                  strokeWidth={2}
                  dot={false}
                  name="Latency (ms)"
                />
              </LineChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-80 flex items-center justify-center text-slate-400">
              Score some logins to see data
            </div>
          )}
        </div>
      </div>

      {/* Risk Score Distribution */}
      <div className="bg-slate-800 p-6 rounded-lg border border-slate-700 mb-8">
        <h3 className="text-lg font-semibold mb-4">Risk Score Distribution</h3>
        {scoreData.length > 0 ? (
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={scoreData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#404854" />
              <XAxis dataKey="time" stroke="#94a3b8" />
              <YAxis stroke="#94a3b8" />
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569' }}
              />
              <Bar dataKey="score" fill="#8b5cf6" name="Risk Score" />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-80 flex items-center justify-center text-slate-400">
            Score some logins to see data
          </div>
        )}
      </div>

      {/* Recent Events */}
      <div className="bg-slate-800 p-6 rounded-lg border border-slate-700">
        <h3 className="text-lg font-semibold mb-4">Recent Scoring Events</h3>
        {results.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-700">
                  <th className="text-left py-3 px-2">Time</th>
                  <th className="text-left py-3 px-2">User</th>
                  <th className="text-left py-3 px-2">Decision</th>
                  <th className="text-left py-3 px-2">Score</th>
                  <th className="text-left py-3 px-2">Latency</th>
                  <th className="text-left py-3 px-2">Rules Hit</th>
                </tr>
              </thead>
              <tbody>
                {results.map((result) => (
                  <tr key={result.id} className="border-b border-slate-700 hover:bg-slate-700/50">
                    <td className="py-3 px-2 text-slate-400">{result.timestamp}</td>
                    <td className="py-3 px-2">{result.user}</td>
                    <td className="py-3 px-2">
                      <span
                        className="px-3 py-1 rounded text-xs font-semibold"
                        style={{
                          backgroundColor: decisionColors[result.decision] + '22',
                          color: decisionColors[result.decision],
                          border: `1px solid ${decisionColors[result.decision]}44`,
                        }}
                      >
                        {result.decision}
                      </span>
                    </td>
                    <td className="py-3 px-2">{result.score}</td>
                    <td className="py-3 px-2">{result.latency.toFixed(2)}ms</td>
                    <td className="py-3 px-2">{result.rules}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-center py-8 text-slate-400">
            No events yet. Click a test scenario above to get started!
          </div>
        )}
      </div>
    </div>
  );
}

function StatCard({ title, value, icon, color = 'default' }) {
  const colorClasses = {
    green: 'bg-emerald-900/30 border-emerald-700',
    yellow: 'bg-amber-900/30 border-amber-700',
    red: 'bg-red-900/30 border-red-700',
    blue: 'bg-blue-900/30 border-blue-700',
    purple: 'bg-purple-900/30 border-purple-700',
    default: 'bg-slate-700/50 border-slate-600',
  };

  return (
    <div className={`${colorClasses[color]} border rounded-lg p-4`}>
      <div className="text-2xl mb-2">{icon}</div>
      <p className="text-slate-400 text-sm">{title}</p>
      <p className="text-2xl font-bold mt-1">{value}</p>
    </div>
  );
}
