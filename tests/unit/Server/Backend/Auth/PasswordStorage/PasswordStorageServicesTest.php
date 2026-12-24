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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use PHPUnit\Framework\TestCase;

final class PasswordStorageServicesTest extends TestCase
{
    private PasswordStorageService $default;

    private PasswordStorageService $bcrypt;

    private PasswordStorageServices $subject;

    protected function setUp(): void
    {
        $this->default = $this->serviceFor(PasswordStorage::argon2id());
        $this->bcrypt = $this->serviceFor(PasswordStorage::bcrypt(4));
        $this->subject = new PasswordStorageServices(
            $this->default,
            [PasswordStorageScheme::Bcrypt->value => $this->bcrypt],
        );
    }

    public function test_it_returns_the_mapped_service_for_a_scheme(): void
    {
        self::assertSame(
            $this->bcrypt,
            $this->subject->forScheme(PasswordStorageScheme::Bcrypt),
        );
    }

    public function test_it_returns_the_default_for_an_unmapped_scheme(): void
    {
        self::assertSame(
            $this->default,
            $this->subject->forScheme(PasswordStorageScheme::Ssha),
        );
    }

    public function test_it_returns_the_default_for_a_null_scheme(): void
    {
        self::assertSame(
            $this->default,
            $this->subject->forScheme(null),
        );
    }

    public function test_it_exposes_the_default(): void
    {
        self::assertSame(
            $this->default,
            $this->subject->default(),
        );
    }

    private function serviceFor(PasswordStorage $storage): PasswordStorageService
    {
        return new PasswordStorageService(
            $storage,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $storage,
            ),
        );
    }
}
