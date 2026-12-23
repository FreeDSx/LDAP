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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Bind;

use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use SensitiveParameter;

use function strtoupper;

/**
 * A configured bind as the replica's own node by a password the replica can change itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RotatableBind
{
    private function __construct(
        private SimpleBindRequest|SaslBindRequest $configured,
        #[SensitiveParameter]
        private string $password,
    ) {}

    /**
     * The bind when it can rotate, or null for one by certificate, by another mechanism or as anything else.
     */
    public static function from(
        ?BindRequest $bind,
        OwnNode $ownNode,
    ): ?self {
        if ($bind instanceof SimpleBindRequest) {
            return self::namingOwnNode(
                $bind,
                $bind->getUsername(),
                $bind->getPassword(),
                $ownNode,
            );
        }
        if (!$bind instanceof SaslBindRequest) {
            return null;
        }
        $options = self::passwordOptionsOf($bind);

        return self::namingOwnNode(
            $bind,
            $options?->getUsername() ?? '',
            $options?->getPassword() ?? '',
            $ownNode,
        );
    }

    /**
     * The bind as configured, by the password the replica was given.
     */
    public function configured(): BindRequest
    {
        return $this->configured;
    }

    public function secretFrom(
        #[SensitiveParameter]
        string $nonce,
    ): string {
        return DerivedNodeSecret::from(
            $this->password,
            $nonce,
        );
    }

    /**
     * The same bind by the password derived from the nonce, leaving the configured request as it is.
     */
    public function derivedFrom(
        #[SensitiveParameter]
        string $nonce,
    ): BindRequest {
        $secret = $this->secretFrom($nonce);

        if ($this->configured instanceof SimpleBindRequest) {
            return (clone $this->configured)->setPassword($secret);
        }
        $options = self::passwordOptionsOf($this->configured);

        return (new SaslBindRequest(
            mechanism: $this->configured->getMechanism(),
            options: $options === null
                ? null
                : (clone $options)->setPassword($secret),
        ))->setVersion($this->configured->getVersion());
    }

    private static function namingOwnNode(
        SimpleBindRequest|SaslBindRequest $bind,
        string $name,
        #[SensitiveParameter]
        string $password,
        OwnNode $ownNode,
    ): ?self {
        if ($password === '' || !$ownNode->isNamedBy($name)) {
            return null;
        }

        return new self(
            $bind,
            $password,
        );
    }

    /**
     * The options holding the bind's name and password, or null when its mechanism is not one a node can rotate by.
     */
    private static function passwordOptionsOf(SaslBindRequest $bind): PlainOptions|ScramOptions|null
    {
        $options = $bind->getOptions();
        $mechanism = strtoupper($bind->getMechanism());

        if ($mechanism === MechanismName::SCRAM_SHA256->value && $options instanceof ScramOptions) {
            return $options;
        }
        if ($mechanism !== MechanismName::PLAIN->value || !$options instanceof PlainOptions) {
            return null;
        }

        // Acting as another identity would change that identity's password instead of the node's.
        return ($options->getAuthzId() ?? '') === ''
            ? $options
            : null;
    }
}
