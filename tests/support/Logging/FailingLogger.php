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

namespace Tests\Support\FreeDSx\Ldap\Logging;

use Psr\Log\AbstractLogger;
use RuntimeException;
use Stringable;

/**
 * PSR-3 logger that fails on every record, as one writing to a full disk would.
 */
final class FailingLogger extends AbstractLogger
{
    /**
     * @param array<string, mixed> $context
     */
    public function log(
        mixed $level,
        string|Stringable $message,
        array $context = [],
    ): void {
        throw new RuntimeException('the log could not be written');
    }
}
