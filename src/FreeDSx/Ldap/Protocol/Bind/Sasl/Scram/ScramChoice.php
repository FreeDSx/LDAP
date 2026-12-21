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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\Scram;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use SensitiveParameter;

use function hash;
use function in_array;
use function random_bytes;
use function strlen;

/**
 * The credential a SCRAM exchange is answered with, and the stored value it came from.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ScramChoice
{
    private function __construct(
        public ScramCredential $credential,
        private ?Dn $dn,
        #[SensitiveParameter]
        private ?string $source,
    ) {}

    public static function of(
        ScramCredential $credential,
        SaslIdentity $identity,
        #[SensitiveParameter]
        string $source,
    ): self {
        return new self(
            $credential,
            $identity->resolvedDn,
            $source,
        );
    }

    public static function mock(ScramCredential $credential): self
    {
        return new self(
            $credential,
            null,
            null,
        );
    }

    public function isMock(): bool
    {
        return $this->source === null;
    }

    /**
     * Whether the identity is the same entry, still holding the value the credential came from.
     */
    public function isStill(SaslIdentity $identity): bool
    {
        if ($this->dn === null || $this->source === null || !$this->dn->equals($identity->resolvedDn)) {
            return false;
        }

        return in_array(
            $this->source,
            $identity->passwords,
            true,
        ) || $identity->sharedSecret() === $this->source;
    }

    /**
     * A credential no proof matches that keeps the salt and iterations the client was sent.
     *
     * @throws SaslException
     */
    public function unmatchable(): ScramCredential
    {
        $length = strlen(hash(
            $this->credential->getAlgorithm()->value,
            '',
            true,
        ));

        return new ScramCredential(
            $this->credential->getAlgorithm(),
            $this->credential->getSalt(),
            $this->credential->getIterations(),
            random_bytes($length),
            random_bytes($length),
        );
    }
}
