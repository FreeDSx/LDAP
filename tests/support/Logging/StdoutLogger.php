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
use Stringable;

use function fwrite;
use function is_scalar;
use function is_string;
use function sprintf;
use function var_export;

/**
 * Writes each log message to stdout, so a test can wait on one instead of sleeping.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StdoutLogger extends AbstractLogger
{
    /**
     * @param mixed[] $context
     */
    public function log(
        $level,
        Stringable|string $message,
        array $context = [],
    ): void {
        fwrite(
            STDOUT,
            sprintf(
                "[%s] %s%s\n",
                is_string($level) ? $level : 'log',
                $message,
                self::scalarsOf($context),
            ),
        );
    }

    /**
     * The scalar context values as key=value pairs, so a test can wait on why something was logged.
     *
     * @param mixed[] $context
     */
    private static function scalarsOf(array $context): string
    {
        $pairs = '';

        foreach ($context as $key => $value) {
            if (is_scalar($value)) {
                $pairs .= sprintf(
                    ' %s=%s',
                    $key,
                    var_export(
                        $value,
                        true,
                    ),
                );
            }
        }

        return $pairs;
    }
}
