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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use SensitiveParameter;

use function sprintf;

/**
 * A configured manager password must be a well-formed hash at the minimum cost, under a scheme a bind could verify.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerPasswordRequirement implements RequirementInterface
{
    public function __construct(
        #[SensitiveParameter]
        private ?string $managerPassword,
        private PasswordStorageService $passwordStorage,
        private CredentialHashFloor $floor,
    ) {}

    public function assertMet(): void
    {
        if ($this->managerPassword === null) {
            return;
        }
        // The value is stored in cn=config as given, where a cleartext one would sit readable.
        if ($this->passwordStorage->recover($this->managerPassword) !== null) {
            throw new RuntimeException('The manager password must be given hashed, under a one-way {SCHEME} prefix.');
        }
        // A cheap hash is quick to reverse, and a malformed one locks the manager out for good.
        if (!$this->floor->meets($this->managerPassword)) {
            throw new RuntimeException(
                'The manager password must be an {ARGON2} argon2id, {BCRYPT} or {CRYPT} hash at the minimum hash cost;'
                . ' replace the configured hash, as the stored one changes only by a modify or an offline replay.',
            );
        }

        try {
            $this->passwordStorage->assertVerifiable($this->managerPassword);
        } catch (InvalidArgumentException $e) {
            throw new RuntimeException(
                sprintf(
                    'The manager password can never be verified. %s',
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }
}
