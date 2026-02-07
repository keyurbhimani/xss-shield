<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>XSS Shield Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
</head>

<body class="bg-gray-100 font-sans leading-normal tracking-normal">

    <nav class="bg-indigo-900 p-4 shadow-lg">
        <div class="container mx-auto flex justify-between items-center">
            <div class="flex items-center">
                <a href="{{ route('xss-shield.dashboard') }}" class="text-white text-xl font-bold flex items-center">
                    XSS Shield
                </a>
            </div>
            <div class="space-x-4">
                <a href="{{ route('xss-shield.dashboard') }}"
                    class="text-indigo-200 hover:text-white transition">Overview</a>
                <a href="{{ route('xss-shield.logs') }}" class="text-indigo-200 hover:text-white transition">Attack
                    Logs</a>
                <a href="/" class="text-indigo-200 hover:text-white transition">Back to App</a>
            </div>
        </div>
    </nav>

    <div class="container mx-auto mt-8 px-4">
        @yield('content')
    </div>

    <footer class="container mx-auto mt-12 py-6 text-center text-gray-500 text-sm border-t border-gray-200">
        <p>XSS Shield v1.0.0 &copy; {{ date('Y') }}</p>
    </footer>

</body>

</html>