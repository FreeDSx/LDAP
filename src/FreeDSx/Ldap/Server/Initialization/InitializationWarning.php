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

namespace FreeDSx\Ldap\Server\Initialization;

use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;

/**
 * An event to record about the configuration the server starts with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class InitializationWarning
{
    /**
     * @param array<string, mixed> $context
     */
    public function __construct(
        public ServerEvent $event,
        public array $context = [],
    ) {}

    /**
     * @param array<string, mixed> $context
     */
    public static function concurrencyLimited(
        ConcurrencyLimitReason $reason,
        array $context = [],
    ): self {
        return new self(
            ServerEvent::ConcurrencyLimited,
            [EventContext::REASON => $reason->value] + $context,
        );
    }

    public static function refusesCredentials(ConfigRefusesCredentialsReason $reason): self
    {
        return new self(
            ServerEvent::ConfigRefusesCredentials,
            [EventContext::REASON => $reason->value],
        );
    }

    public static function cleartextPasswordStorage(): self
    {
        return new self(ServerEvent::CleartextPasswordStorage);
    }

    public static function cleartextBindsAllowed(): self
    {
        return new self(ServerEvent::CleartextBindsAllowed);
    }

    /**
     * @param list<string> $definitions
     * @param list<string> $broken The other shipped definitions that refer to one no longer there.
     */
    public static function shippedSchemaReplaced(
        array $definitions,
        array $broken,
    ): self {
        return new self(
            ServerEvent::ShippedSchemaReplaced,
            [
                EventContext::DEFINITIONS => $definitions,
                EventContext::BROKEN_DEFINITIONS => $broken,
            ],
        );
    }
}
