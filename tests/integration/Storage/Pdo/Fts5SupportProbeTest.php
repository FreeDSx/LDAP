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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use PDO;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class Fts5SupportProbeTest extends TestCase
{
    #[RunInSeparateProcess]
    public function test_running_out_of_memory_while_probing_is_not_taken_for_a_build_without_fts5(): void
    {
        // SQLite only lets this process-wide limit be lowered, which is why the test runs in a process of its own.
        (new PDO('sqlite::memory:'))->exec('PRAGMA hard_heap_limit = 100000');

        $this->expectException(StorageResourceExhaustedException::class);

        Fts5SubstringIndex::isSupported();
    }
}
