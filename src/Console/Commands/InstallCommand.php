<?php

namespace KD\XssShield\Console\Commands;

use Illuminate\Console\Command;

class InstallCommand extends Command
{
    protected $signature = 'xss-shield:install {--force : Overwrite existing configuration}';
    protected $description = 'Install the XSS Shield package';

    public function handle(): int
    {
        $this->info('Installing XSS Shield...');

        // Publish configuration
        $this->call('vendor:publish', [
            '--tag' => 'xss-shield-config',
            '--force' => $this->option('force', false),
        ]);

        // Publish migrations
        $this->call('vendor:publish', [
            '--tag' => 'xss-shield-migrations',
            '--force' => $this->option('force', false),
        ]);

        // Run migrations
        if ($this->confirm('Would you like to run the migrations now?', true)) {
            $this->call('migrate');
        }

        $this->newLine();
        $this->info('✓ XSS Shield installed successfully!');
        $this->newLine();
        $this->line('Next steps:');
        $this->line('1. Configure your policies in config/xss-shield.php');
        $this->line('2. Add middleware to your routes or global middleware');
        $this->line('3. Use @xss directive in Blade templates');
        $this->line('4. Test protection with: php artisan xss-shield:test');
        $this->newLine();

        return self::SUCCESS;
    }
}
