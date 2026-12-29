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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PolicyPasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use PHPUnit\Framework\TestCase;

final class PolicyPasswordStorageSelectorTest extends TestCase
{
    private PasswordStorageService $default;

    private PasswordStorageService $bcrypt;

    private PasswordStorageServices $services;

    protected function setUp(): void
    {
        $this->default = $this->serviceFor(PasswordStorage::argon2id());
        $this->bcrypt = $this->serviceFor(PasswordStorage::bcrypt(4));
        $this->services = new PasswordStorageServices(
            $this->default,
            [PasswordStorageScheme::Bcrypt->value => $this->bcrypt],
        );
    }

    public function test_it_selects_the_service_for_the_policy_scheme(): void
    {
        $selector = $this->selectorFor(new PasswordPolicy(
            storageScheme: PasswordStorageScheme::Bcrypt,
        ));

        self::assertSame(
            $this->bcrypt,
            $selector->serviceFor($this->user()),
        );
    }

    public function test_it_falls_back_to_the_default_when_the_policy_names_no_scheme(): void
    {
        $selector = $this->selectorFor(new PasswordPolicy());

        self::assertSame(
            $this->default,
            $selector->serviceFor($this->user()),
        );
    }

    public function test_it_falls_back_to_the_default_when_no_policy_governs_the_entry(): void
    {
        $selector = $this->selectorFor(null);

        self::assertSame(
            $this->default,
            $selector->serviceFor($this->user()),
        );
    }

    public function test_it_selects_the_service_for_a_policy_already_resolved(): void
    {
        $selector = $this->selectorFor(null);

        self::assertSame(
            [
                $this->bcrypt,
                $this->default,
            ],
            [
                $selector->serviceForPolicy(new PasswordPolicy(
                    storageScheme: PasswordStorageScheme::Bcrypt,
                )),
                $selector->serviceForPolicy(null),
            ],
        );
    }

    private function selectorFor(?PasswordPolicy $governing): PolicyPasswordStorageSelector
    {
        $backend = $this->createStub(ReadBackendInterface::class);

        return new PolicyPasswordStorageSelector(
            $this->services,
            new PasswordPolicyResolver(
                $backend,
                new DefaultPolicySource(
                    $backend,
                    $governing,
                ),
            ),
        );
    }

    private function user(): Entry
    {
        return new Entry(new Dn('cn=user,dc=foo,dc=bar'));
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
