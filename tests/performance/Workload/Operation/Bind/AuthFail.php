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

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use RuntimeException;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\PreparedOperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SeedPicks;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

/**
 * Authenticates a seeded person with a wrong password, the rejection a typo or a guess meets.
 */
final readonly class AuthFail implements PreparedOperationInterface
{
    private const WRONG_SUFFIX = '-wrong';

    public function __construct(
        private SeedPicks $picks,
        private PersonBinder $binder,
    ) {}

    public static function name(): string
    {
        return 'auth-fail';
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

    /**
     * @throws BindException when the server answers the bind with anything but invalidCredentials
     * @throws RuntimeException when the wrong password is accepted
     */
    public function run(LdapClient $client): int
    {
        $idx = $this->picks->seedIndex();

        try {
            $this->binder->bind(
                $client,
                $idx,
                SeedPasswords::cleartext($idx) . self::WRONG_SUFFIX,
            );
        } catch (BindException $e) {
            if ($e->getCode() !== ResultCode::INVALID_CREDENTIALS) {
                throw $e;
            }

            return 0;
        }

        throw new RuntimeException('A seeded person bound with a wrong password.');
    }
}
