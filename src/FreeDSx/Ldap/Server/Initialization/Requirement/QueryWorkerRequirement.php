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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;

/**
 * PHP must be able to start the processes that run database queries for a runner whose clients share a process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class QueryWorkerRequirement implements RequirementInterface
{
    private const FUNCTIONS = [
        'proc_open',
        'proc_close',
        'proc_get_status',
        'proc_terminate',
    ];

    public function __construct(private PhpRuntime $php) {}

    public function assertMet(): void
    {
        $missing = array_filter(
            self::FUNCTIONS,
            fn(string $function): bool => !$this->php->hasFunction($function),
        );

        if ($missing === []) {
            return;
        }

        throw new RuntimeException(sprintf(
            'The Fiber runner starts processes to query the database. Remove %s from disable_functions in your php.ini.',
            implode(
                ', ',
                $missing,
            ),
        ));
    }
}
