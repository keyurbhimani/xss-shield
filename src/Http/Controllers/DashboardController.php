<?php

namespace KD\XssShield\Http\Controllers;

use Illuminate\Http\Request;
use KD\XssShield\Services\LogService;

class DashboardController
{
    protected LogService $logService;

    public function __construct(LogService $logService)
    {
        $this->logService = $logService;
    }

    public function index()
    {
        $stats = $this->logService->getStatistics([
            'from' => now()->subDays(30),
            'to' => now(),
        ]);

        return view('xss-shield::dashboard.index', compact('stats'));
    }

    public function clear()
    {
        if ($this->logService->clearLogs()) {
            return redirect()->back()->with('success', 'All logs cleared successfully.');
        }

        return redirect()->back()->with('error', 'Failed to clear logs.');
    }

    public function logs(Request $request)
    {
        $limit = $request->get('limit', 15);
        $logs = $this->logService->getPaginatedLogs($limit);

        return view('xss-shield::dashboard.logs', compact('logs'));
    }

    public function statistics(Request $request)
    {
        $period = $request->get('period', 'last-month');

        $stats = $this->logService->getStatistics([
            'from' => now()->subMonth(),
            'to' => now(),
        ]);

        return response()->json($stats);
    }
}
