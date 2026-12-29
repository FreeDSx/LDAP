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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

/**
 * Selects the runner for every server a suite starts.
 */
trait RunnerArgsTrait
{
    /**
     * Hook for subclasses to name the runner the server runs under.
     *
     * @return list<string>
     */
    protected static function runnerArgs(): array
    {
        return [];
    }

    /**
     * @param list<string> $extraArgs
     * @param list<string> $phpArgs
     */
    protected function createServerProcess(
        string $transport,
        array $extraArgs = [],
        ?int $openFileLimit = null,
        array $phpArgs = [],
    ): string {
        return parent::createServerProcess(
            $transport,
            [...$extraArgs, ...static::runnerArgs()],
            $openFileLimit,
            $phpArgs,
        );
    }
}
