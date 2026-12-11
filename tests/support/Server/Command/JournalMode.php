<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

/**
 * What a test server's change journal records writes for: sync serves them to consumers, audit logs them to a file.
 */
enum JournalMode: string
{
    case Off = 'off';

    case Sync = 'sync';

    case Audit = 'audit';

    case Both = 'both';

    public function servesSync(): bool
    {
        return $this === self::Sync || $this === self::Both;
    }

    public function recordsAudit(): bool
    {
        return $this === self::Audit || $this === self::Both;
    }
}
