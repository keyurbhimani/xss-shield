<?php

use Illuminate\Support\Facades\Route;
use KD\XssShield\Http\Controllers\DashboardController;
use KD\XssShield\Http\Controllers\CspViolationController;

$prefix = config('xss-shield.dashboard.route_prefix', 'xss-shield');
$middleware = config('xss-shield.dashboard.middleware', ['web', 'auth']);

Route::prefix($prefix)->middleware($middleware)->group(function () {
    Route::get('/dashboard', [DashboardController::class, 'index'])->name('xss-shield.dashboard');
    Route::get('/logs', [DashboardController::class, 'logs'])->name('xss-shield.logs');
    Route::delete('/logs/clear', [DashboardController::class, 'clear'])->name('xss-shield.logs.clear');
    Route::get('/statistics', [DashboardController::class, 'statistics'])->name('xss-shield.statistics');
});

// CSP Violation reporting endpoint (no auth required)
Route::post('/csp-violation-report', [CspViolationController::class, 'report'])
    ->name('xss-shield.csp-violation');
