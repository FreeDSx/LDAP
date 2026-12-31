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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;

/**
 * Records each part of the shared configuration a server starts or reloads without.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NotAdoptedLog
{
    private EventLogger $events;

    public function __construct(ServerOptions $options)
    {
        $this->events = new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        );
    }

    public function record(
        Dn $dn,
        SharedConfigNotAdoptedReason $reason,
        ?InvalidArgumentException $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::SharedConfigNotAdopted,
            [
                EventContext::DN => $dn->toString(),
                EventContext::REASON => $reason->value,
            ],
            cause: $cause,
        );
    }

    /**
     * Records the entry that keeps every one of its kind from being adopted.
     */
    public function recordUnreadable(UnreadableEntryException $entry): void
    {
        $this->record(
            $entry->dn,
            SharedConfigNotAdoptedReason::Invalid,
            $entry,
        );
    }

    public function recordSkipped(UnreadableEntryException ...$rules): void
    {
        foreach ($rules as $rule) {
            $this->record(
                $rule->dn,
                SharedConfigNotAdoptedReason::Skipped,
                $rule,
            );
        }
    }
}
