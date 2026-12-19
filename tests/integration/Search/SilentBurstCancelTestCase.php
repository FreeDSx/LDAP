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

namespace Tests\Integration\FreeDSx\Ldap\Search;

/**
 * The silent scan cases plus a silent burst, for storage whose writes outpace a listen enough to form one.
 */
abstract class SilentBurstCancelTestCase extends SilentScanCancelTestCase
{
    public function testACancelStopsASilentBurstOfAListenAndTheRequestBehindItIsAnswered(): void
    {
        $this->assertACancelStopsASilentBurst();
    }
}
