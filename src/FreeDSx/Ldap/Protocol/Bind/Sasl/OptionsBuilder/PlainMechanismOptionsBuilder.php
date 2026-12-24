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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\PlainOptions;
use SensitiveParameter;

/**
 * Builds options for the PLAIN SASL mechanism on the server side.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PlainMechanismOptionsBuilder implements MechanismOptionsBuilderInterface
{
    use RequireIdentityTrait;

    public function __construct(
        private readonly PasswordAuthenticatableInterface $authenticator,
        private readonly PasswordStorageService $passwordStorage,
    ) {}

    /**
     * {@inheritDoc}
     */
    public function buildOptions(
        ?string $received,
        MechanismName $mechanism,
    ): ?ChallengeOptionsInterface {
        return (new PlainOptions())->setValidate(
            function (?string $authzId, string $authcId, string $password): bool {
                $identity = $this->authenticator->getSaslIdentity(
                    $authcId,
                    MechanismName::PLAIN,
                );

                // Refuses a name that reached no stored value at the cost of one that did.
                if ($identity === null) {
                    $this->passwordStorage->verifyDummy($password);

                    return false;
                }

                if (!$this->matchesAny($password, $identity)) {
                    return false;
                }

                $this->requireIdentity($identity);

                return true;
            },
        );
    }

    private function matchesAny(
        #[SensitiveParameter]
        string $password,
        SaslIdentity $identity,
    ): bool {
        foreach ($identity->passwords as $stored) {
            if ($this->passwordStorage->verify($password, $stored, $identity->resolvedDn)) {
                return true;
            }
        }

        return false;
    }
}
