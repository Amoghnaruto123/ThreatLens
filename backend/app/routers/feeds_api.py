from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.feeds.ingest import ingest_feed
from app.models import Feed, User
from app.schemas_intel import FeedOut, FeedUpdate

router = APIRouter(prefix="/api/v1/feeds", tags=["feeds"])


@router.get("", response_model=list[FeedOut])
def list_feeds(
    user: User = Depends(require_permission("feeds.configure")),
    db: Session = Depends(get_db),
):
    feeds = db.scalars(select(Feed).order_by(Feed.id)).all()
    return [FeedOut.model_validate(f) for f in feeds]


@router.patch("/{feed_id}", response_model=FeedOut)
def update_feed(
    feed_id: int,
    body: FeedUpdate,
    request: Request,
    user: User = Depends(require_permission("feeds.configure")),
    db: Session = Depends(get_db),
):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed not found")
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(feed, key, value)
    db.commit()
    log_event(
        db,
        action="feed.update",
        user=user,
        resource_type="feed",
        resource_id=str(feed_id),
        ip=client_ip(request),
        details=changes,
    )
    return FeedOut.model_validate(feed)


@router.post("/{feed_id}/poll")
def poll_feed(
    feed_id: int,
    request: Request,
    user: User = Depends(require_permission("feeds.configure")),
    db: Session = Depends(get_db),
):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed not found")
    result = ingest_feed(db, feed)
    log_event(
        db,
        action="feed.poll.manual",
        user=user,
        resource_type="feed",
        resource_id=str(feed_id),
        outcome=result["outcome"],
        ip=client_ip(request),
        details={"message": result["message"]},
    )
    return result
