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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;

/**
 * Runs the shared proxy runner suite against the PcntlServerRunner.
 */
final class ProxyRunnerPcntlTest extends ProxyRunnerTestCase
{
    use PcntlRunnerTrait;
}
