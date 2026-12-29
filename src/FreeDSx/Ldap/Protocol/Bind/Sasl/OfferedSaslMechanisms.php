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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl;

use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;

use function array_filter;
use function array_map;
use function array_values;
use function in_array;

/**
 * The SASL mechanisms this server advertises and accepts, which leaves out any its listener cannot support.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OfferedSaslMechanisms
{
    /**
     * @param list<SaslMechanism> $mechanisms
     */
    public function __construct(private array $mechanisms = []) {}

    /**
     * EXTERNAL needs a verified client certificate, which every server sharing the settings may not ask for.
     */
    public static function of(
        AuthSettings $settings,
        NetworkConfig $network,
    ): self {
        return new self(array_values(array_filter(
            $settings->getSaslMechanisms(),
            static fn(SaslMechanism $mechanism): bool => $mechanism !== SaslMechanism::External
                || $network->getClientCertificates()->areVerified(),
        )));
    }

    public function isEmpty(): bool
    {
        return $this->mechanisms === [];
    }

    public function has(string $name): bool
    {
        return in_array(
            SaslMechanism::tryFrom($name),
            $this->mechanisms,
            true,
        );
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_map(
            static fn(SaslMechanism $mechanism): string => $mechanism->value,
            $this->mechanisms,
        );
    }
}
