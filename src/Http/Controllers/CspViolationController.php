<?php

namespace KD\XssShield\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

class CspViolationController
{
    public function report(Request $request)
    {
        $violation = $request->all();

        Log::channel('security')->warning('CSP Violation Reported', [
            'document-uri' => $violation['document-uri'] ?? null,
            'violated-directive' => $violation['violated-directive'] ?? null,
            'blocked-uri' => $violation['blocked-uri'] ?? null,
            'source-file' => $violation['source-file'] ?? null,
            'line-number' => $violation['line-number'] ?? null,
        ]);

        return response()->json(['status' => 'reported'], 204);
    }
}
