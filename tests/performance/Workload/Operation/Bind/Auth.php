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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind;

use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\PreparedOperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SeedPicks;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

/**
 * Authenticates a seeded person with their own password, as an application signing in a user does.
 */
final readonly class Auth implements PreparedOperationInterface
{
    public function __construct(
        private SeedPicks $picks,
        private PersonBinder $binder,
    ) {}

    public static function name(): string
    {
        return 'auth';
    }

    public static function flags(): array
    {
        return [OperationFlag::BindsAsPerson];
    }

    public static function create(OperationContext $context): self
    {
        return new self(
            $context->picks,
            $context->personBinder,
        );
    }

    public function prepare(LdapClient $client): void
    {
        $this->binder->open();
    }

    public function run(LdapClient $client): int
    {
        $idx = $this->picks->seedIndex();
        $this->binder->bind(
            $client,
            $idx,
            SeedPasswords::cleartext($idx),
        );

        return 0;
    }
}
