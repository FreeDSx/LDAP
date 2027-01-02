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
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\ServerOptions;

use function implode;
use function sprintf;

/**
 * Workers that start anew get the options as they were when the server was made.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnchangedOptionsRequirement implements RequirementInterface
{
    public function __construct(
        private ServerOptions|ProxyOptions $options,
        private WorkerLimit $limit,
        private PhpRuntime $php,
    ) {}

    public function assertMet(): void
    {
        if (!$this->php->isWindows() || $this->limit->workers() === 1) {
            return;
        }

        $changed = $this->options
            ->getPackedOptions()
            ->changedIn($this->options);
        if ($changed === []) {
            return;
        }

        throw new RuntimeException(sprintf(
            'With several workers on Windows, set these before you create the server, or in the setup file if they are '
                . 'objects of your own: %s.',
            implode(
                ', ',
                $changed,
            ),
        ));
    }
}
