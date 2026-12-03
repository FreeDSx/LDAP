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

use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Search\Vlv;
use Tests\Integration\FreeDSx\Ldap\ExternalLdapTestCase;
use Throwable;

class VlvTest extends ExternalLdapTestCase
{
    private Vlv $vlv;

    private SearchRequest $search;

    private LdapClient $client;

    protected function setUp(): void
    {
        $this->client = $this->getClient();
        $this->bindClient($this->client);

        $this->search = Operations::search(Filters::and(
            Filters::equal('objectClass', 'inetOrgPerson'),
            Filters::startsWith('cn', 'B'),
        ), 'sn', 'givenName');

        $this->vlv = new Vlv(
            $this->client,
            $this->search,
            'sn',
        );
    }

    protected function tearDown(): void
    {
        try {
            $this->client->unbind();
        } catch (Throwable) {
        }

        parent::tearDown();
    }

    public function testVlv(): void
    {
        $this->assertCount(
            101,
            $this->vlv->getEntries(),
        );
        $this->assertSame(
            453,
            $this->vlv->listSize(),
        );
        $this->assertSame(
            1,
            $this->vlv->listOffset(),
        );
        $this->assertTrue($this->vlv->isAtStartOfList());

        $this->vlv->moveForward(100);

        $this->assertCount(
            101,
            $this->vlv->getEntries(),
        );
        $this->assertSame(
            101,
            $this->vlv->listOffset(),
        );

        $this->vlv->moveTo(300);

        $this->assertCount(
            101,
            $this->vlv->getEntries(),
        );
        $this->assertSame(
            300,
            $this->vlv->listOffset(),
        );

        $this->vlv->moveBackward(100);

        $this->assertCount(
            101,
            $this->vlv->getEntries(),
        );
        $this->assertSame(
            200,
            $this->vlv->listOffset(),
        );

        $this->vlv->moveTo((int) $this->vlv->listSize());

        $this->assertCount(
            1,
            $this->vlv->getEntries(),
        );
        $this->assertTrue($this->vlv->isAtEndOfList());
    }

    public function testVlvAsPercentage(): void
    {
        $this->search = Operations::search(Filters::and(
            Filters::equal('objectClass', 'inetOrgPerson'),
            Filters::startsWith('cn', 'E'),
        ), 'sn', 'givenName');
        $this->vlv = new Vlv(
            $this->client,
            $this->search,
            'sn',
        );

        $this->vlv->asPercentage();
        $this->vlv->beforePosition(100);
        $this->vlv->moveTo(50);

        $this->assertCount(
            201,
            $this->vlv->getEntries(),
        );
        $this->assertGreaterThan(
            215,
            $this->vlv->listOffset(),
        );
        $this->assertLessThan(
            225,
            $this->vlv->listOffset(),
        );

        $this->vlv->moveForward(25);

        $this->assertCount(
            201,
            $this->vlv->getEntries(),
        );
        $this->assertGreaterThan(
            325,
            $this->vlv->listOffset(),
        );
        $this->assertLessThan(
            335,
            $this->vlv->listOffset(),
        );

        $this->vlv->moveBackward(50);

        $this->assertCount(
            201,
            $this->vlv->getEntries(),
        );
        $this->assertGreaterThan(
            105,
            $this->vlv->listOffset(),
        );
        $this->assertLessThan(
            115,
            $this->vlv->listOffset(),
        );

        $this->assertSame(
            25,
            $this->vlv->position(),
        );
        $this->assertSame(
            440,
            $this->vlv->listSize(),
        );

        $this->vlv->moveTo(100);
        $this->vlv->getEntries()->count();

        $this->assertTrue($this->vlv->isAtEndOfList());

        $this->vlv->moveTo(1);
        $this->vlv->getEntries();

        $this->assertTrue($this->vlv->isAtStartOfList());
    }

    public function testVlvTypedownTargetsTheFirstEntryAtOrPastTheValue(): void
    {
        $this->vlv->afterPosition(4);
        $this->vlv->startAtValue('M');

        $target = $this->vlv->getEntries()->first();
        $position = (int) $this->vlv->listOffset();
        $previous = (new Vlv(
            $this->client,
            $this->search,
            'sn',
            after: 0,
        ))->startAt($position - 1)->getEntries()->first();

        $this->assertGreaterThan(
            1,
            $position,
        );
        $this->assertGreaterThanOrEqual(
            0,
            strcasecmp(
                (string) $target?->get('sn')?->firstValue(),
                'M',
            ),
        );
        $this->assertLessThan(
            0,
            strcasecmp(
                (string) $previous?->get('sn')?->firstValue(),
                'M',
            ),
        );
    }
}
