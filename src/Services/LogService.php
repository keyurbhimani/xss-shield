<?php

namespace KD\XssShield\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

class LogService
{
    /**
     * Log an XSS attack.
     */
    public function logAttack(array $data): void
    {
        $driver = config('xss-shield.logging.drivers.0', 'database');

        match ($driver) {
            'database' => $this->logToDatabase($data),
            'file' => $this->logToFile($data),
            default => $this->logToDatabase($data),
        };
    }

    /**
     * Log to database.
     */
    protected function logToDatabase(array $data): void
    {
        try {
            DB::table('xss_logs')->insert([
                'type' => $data['type'] ?? 'unknown',
                'ip' => $data['ip'] ?? null,
                'url' => $data['url'] ?? null,
                'method' => $data['method'] ?? null,
                'field' => $data['field'] ?? null,
                'payload' => $data['payload'] ?? null,
                'user_id' => $data['user_id'] ?? null,
                'user_agent' => $data['user_agent'] ?? null,
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        } catch (\Exception $e) {
            // Silently fail if table doesn't exist yet
            Log::warning('Failed to log XSS attack to database: ' . $e->getMessage());
        }
    }

    /**
     * Log to file.
     */
    protected function logToFile(array $data): void
    {
        Log::channel('security')->warning('XSS Attack Detected', $data);
    }

    /**
     * Get recent attacks.
     */
    public function getRecentAttacks(int $limit = 100): array
    {
        try {
            return DB::table('xss_logs')
                ->orderBy('created_at', 'desc')
                ->limit($limit)
                ->get() // Returns Collection
                ->toArray();
        } catch (\Exception $e) {
            return [];
        }
    }

    /**
     * Get paginated logs.
     */
    public function getPaginatedLogs(int $perPage = 15)
    {
        return DB::table('xss_logs')
            ->orderBy('created_at', 'desc')
            ->paginate($perPage);
    }

    /**
     * Clear all logs.
     */
    public function clearLogs(): bool
    {
        try {
            DB::table('xss_logs')->truncate();
            return true;
        } catch (\Exception $e) {
            \Illuminate\Support\Facades\Log::error('Clear Logs Error: ' . $e->getMessage());
            return false;
        }
    }

    /**
     * Get attack statistics.
     */
    public function getStatistics(array $options = []): array
    {
        try {
            // Clone query for efficiency
            $baseQuery = DB::table('xss_logs');
            if (!empty($options['from'])) {
                $baseQuery->where('created_at', '>=', $options['from']);
            }
            if (!empty($options['to'])) {
                $baseQuery->where('created_at', '<=', $options['to']);
            }

            // 1. Total Attacks
            $total = $baseQuery->count();

            // 2. Blocked Attacks
            $blocked = $total;

            // 3. Top IPs
            $topIps = $baseQuery->clone()
                ->select('ip', DB::raw('count(*) as count'))
                ->groupBy('ip')
                ->orderByDesc('count')
                ->limit(5) // Limit at DB level for performance
                ->pluck('count', 'ip')
                ->toArray();

            // 4. Daily Trend - PHP side grouping for maximum compatibility
            // Fetch only necessary columns to minimize memory usage
            $dailyTrend = $baseQuery->clone()
                ->select('created_at')
                ->orderBy('created_at')
                ->get()
                ->groupBy(function ($item) {
                    return substr($item->created_at, 0, 10);
                })
                ->map(function ($group) {
                    return $group->count();
                })
                ->toArray();

            // 5. Type Distribution - PHP side grouping
            $typeDistribution = $baseQuery->clone()
                ->select('type')
                ->get()
                ->groupBy('type')
                ->map(function ($group) {
                    return $group->count();
                })
                ->toArray();

            // 6. Recent Logs
            $recentLogs = $baseQuery->clone()
                ->orderByDesc('created_at')
                ->limit(10)
                ->get();

            return [
                'total' => $total,
                'blocked' => $blocked,
                'top_ips' => $topIps,
                'daily_trend' => $dailyTrend, // Returns ['YYYY-MM-DD' => count, ...]
                'type_distribution' => $typeDistribution,
                'recent_logs' => $recentLogs,
            ];
        } catch (\Exception $e) {
            \Illuminate\Support\Facades\Log::error('Stats Error: ' . $e->getMessage());
            return [
                'total' => 0,
                'blocked' => 0,
                'top_ips' => [],
                'daily_trend' => [],
                'type_distribution' => [],
                'recent_logs' => [],
            ];
        }
    }
}
