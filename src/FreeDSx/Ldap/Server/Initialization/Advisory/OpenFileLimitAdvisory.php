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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\System\Resources\OpenFileLimit;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * A process that clients share holds all of their open files and can reach the open-file limit first.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OpenFileLimitAdvisory implements AdvisoryInterface
{
    public function __construct(
        private ServerListenerOptionsInterface $options,
        private OpenFileLimit $openFileLimit,
        private int $descriptorsPerClient,
        private ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ) {}

    public function warnings(): array
    {
        if (!$this->options->getRunnerConfig()->sharesProcess()) {
            return [];
        }

        $maxConnections = $this->options->getNetworkConfig()->getMaxConnections();
        $ofProcess = $this->ceiling->shareOf($maxConnections);
        if (!$this->openFileLimit->isReachedBefore($ofProcess, $this->descriptorsPerClient)) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::OpenFileLimit,
                [
                    'open_file_limit' => $this->openFileLimit->getSoftLimit(),
                    'max_connections' => $this->ceiling->applyTo($maxConnections),
                    'descriptors_per_client' => $this->descriptorsPerClient,
                ],
            ),
        ];
    }
}
