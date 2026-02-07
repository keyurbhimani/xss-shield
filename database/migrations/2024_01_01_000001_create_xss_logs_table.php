<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::create('xss_logs', function (Blueprint $table) {
            $table->id();
            $table->string('type')->index();
            $table->string('ip')->nullable();
            $table->text('url')->nullable();
            $table->string('method', 10)->nullable();
            $table->string('field')->nullable();
            $table->text('payload')->nullable();
            $table->unsignedBigInteger('user_id')->nullable()->index();
            $table->text('user_agent')->nullable();
            $table->timestamps();

            $table->index('created_at');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('xss_logs');
    }
};
