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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextPasswordStorageAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use PHPUnit\Framework\TestCase;

final class CleartextPasswordStorageAdvisoryTest extends TestCase
{
    private CleartextPasswordStorageAdvisory $subject;

    protected function setUp(): void
    {
        $this->subject = new CleartextPasswordStorageAdvisory(PasswordStorage::clear());
    }

    public function test_it_warns_when_the_clear_scheme_is_configured(): void
    {
        self::assertEquals(
            [InitializationWarning::cleartextPasswordStorage()],
            $this->subject->warnings(),
        );
    }

    public function test_it_does_not_warn_for_a_hashing_scheme(): void
    {
        self::assertSame(
            [],
            (new CleartextPasswordStorageAdvisory(PasswordStorage::argon2id()))->warnings(),
        );
    }
}
