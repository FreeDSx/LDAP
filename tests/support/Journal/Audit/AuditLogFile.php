<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Support\FreeDSx\Ldap\Journal\Audit;

use Tests\Support\FreeDSx\Ldap\TestWorker;

use function clearstatcache;
use function file_exists;
use function file_get_contents;
use function unlink;

/**
 * The audit log the test server of one worker appends to.
 */
final readonly class AuditLogFile
{
    public string $path;

    public function __construct()
    {
        $this->path = TestWorker::path('audit.jsonl');
    }

    public function contents(): string
    {
        clearstatcache();

        return file_exists($this->path)
            ? (string) file_get_contents($this->path)
            : '';
    }

    public function remove(): void
    {
        if (file_exists($this->path)) {
            unlink($this->path);
        }
    }
}
